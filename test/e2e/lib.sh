# Shared settings and helpers for the Kedgr e2e harness. Source it from a script; never run it.
#
# The harness runs in WSL (distro Ubuntu) against an isolated single-node Swarm daemon. It creates only what carries the
# e2e labels or names below, and it writes only under $E2E_ROOT.

export PATH=/usr/bin:/bin
export KEDGR_TOKEN_STORE=none
# Binaries built from a tag before the rename read the former variable.
export BERTHY_TOKEN_STORE=none
unset KEDGR_ENV

# These lab defaults keep their pre-rename names.
GO=${GO:-/var/tmp/berthy-phase1/go/bin/go}
DOCKER_BIN=${DOCKER_BIN:-/var/tmp/berthy-phase1/bin/docker}
SOCK=${SOCK:-/var/tmp/berthy-phase2/docker.sock}
# The standalone Compose v2 CLI of the fixture, which the agent runs as its compose_command.
COMPOSE_BIN=${COMPOSE_BIN:-/var/tmp/berthy-phase1/cli-plugins/docker-compose}

E2E_ROOT=${E2E_ROOT:-$HOME/berthy-e2e/harness}
FIXTURE_ID=$(printf '%s' "$(realpath -m "$E2E_ROOT")" | sha256sum | cut -d' ' -f1)
SRC=$E2E_ROOT/src            # rsynced copy of the repo (native fs)
BIN=$E2E_ROOT/bin/kedgr
CF_CLI_BIN=$E2E_ROOT/bin/kedgr-cloudflare-e2e # scenario CLI only; agents continue using BIN
TG_BIN=$E2E_ROOT/bin/faketelegram
OTLP_BIN=$E2E_ROOT/bin/fakeotlp
HOOK_BIN=$E2E_ROOT/bin/fakewebhook
S3_BIN=$E2E_ROOT/bin/fakes3
CF_BIN=$E2E_ROOT/bin/fakecloudflare
CFD_BIN=$E2E_ROOT/bin/fakecloudflared
TRIVY_BIN=$E2E_ROOT/bin/faketrivy
TUI_BIN=$E2E_ROOT/bin/tuidriver
MCP_BIN=$E2E_ROOT/bin/mcpdriver
NAMES_BIN=$E2E_ROOT/bin/fixture-names
CLUSTER_BIN=$E2E_ROOT/bin/fixture-cluster
RUN=$E2E_ROOT/run            # agent config, tokens, state, CLI configs, pids
LOG=$E2E_ROOT/logs
MAN=$E2E_ROOT/manifest       # manifest dir scenarios deploy from
# The environment, project, registry and listen addresses default to the values below. Two runs on the same daemon at once (a
# checkout's own run and another's) set their own, with their own E2E_ROOT, so they never share a Swarm service, a registry
# container or a port. For example: ENVN=e2e9 PROJECT=e2e9 REG=127.0.0.1:15031 REG_NAME=e2e9-registry AGENT_LISTEN=127.0.0.1:19511
# AGENT2_LISTEN=127.0.0.1:19541.
ENVN=${ENVN:-e2e}
PROJECT=${PROJECT:-e2e}
NETWORK=$PROJECT-$ENVN
REG=${REG:-127.0.0.1:15021}          # throwaway unauthenticated registry
REG_NAME=${REG_NAME:-e2e-registry}   # its container name
AGENT_LISTEN=${AGENT_LISTEN:-127.0.0.1:19501}
AGENT2_LISTEN=${AGENT2_LISTEN:-127.0.0.1:19502}   # second agent; per slot: 1954<SLOT> or similar
TG_LISTEN=${TG_LISTEN:-127.0.0.1:18901}
OTLP_LISTEN=${OTLP_LISTEN:-127.0.0.1:18902}
HOOK_LISTEN=${HOOK_LISTEN:-127.0.0.1:18903}   # fake webhook for alerts and heartbeat; per slot: 1895<SLOT>
S3_LISTEN=${S3_LISTEN:-127.0.0.1:18904}       # fake S3 for backups; per slot: 1897<SLOT>
S3_BUCKET=${S3_BUCKET:-e2e-backups}           # the bucket the fake S3 starts with
# The repo is two directories above this file, so the harness works from any checkout, including /mnt/d.
REPO=${REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}

# The tokens that setup.sh wrote. Before setup has run there are none, and the CLI says so.
if [ -f "$RUN/env.sh" ]; then . "$RUN/env.sh"; fi

# current_schema_version prints the latest schema version from the built source's schemaSteps table.
current_schema_version() {
  local file="$SRC/internal/state/schema.go" v
  if [ ! -f "$file" ]; then
    file="$REPO/internal/state/schema.go"
  fi
  v=$(python3 - "$file" <<'PY'
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"var\s+schemaSteps\s*=\s*\[\.\.\.\]schemaStep\s*\{(.*?)^\}", src, re.S | re.M)
assert m, f"schemaSteps table not found in {sys.argv[1]}"
nums = [int(n) for n in re.findall(r"(?m)^\s*([0-9]+)\s*:", m.group(1))]
assert nums, f"no schema steps found in {sys.argv[1]}"
print(max(nums))
PY
  ) || return 1
  [ -n "$v" ] || return 1
  printf '%s\n' "$v"
}

# cloudflare_oauth_runtime ORIGIN [files|none] [CALLBACK]: opt a scenario into the tagged CLI's isolated OAuth runtime.
# Call after setup and after starting the fake; ordinary CLI and agent entry paths do not use these overrides.
cloudflare_oauth_runtime() {
  local origin=${1%/} mode=${2:-files} callback=${3:-http://127.0.0.1:0/oauth/callback}
  case $mode in files|none) ;; *) echo 'OAuth fixture store must be files or none' >&2; return 1 ;; esac
  (umask 077; mkdir -p "$RUN/cloudflare-oauth") || return 1
  chmod 700 "$RUN/cloudflare-oauth" || return 1
  export KEDGR_E2E_CLOUDFLARE_STATE_DIR="$RUN/cloudflare-oauth"
  export KEDGR_E2E_CLOUDFLARE_STORE="$mode"
  export KEDGR_E2E_CLOUDFLARE_AUTHORIZE_URL="$origin/oauth2/auth"
  export KEDGR_E2E_CLOUDFLARE_TOKEN_URL="$origin/oauth2/token"
  export KEDGR_E2E_CLOUDFLARE_REVOKE_URL="$origin/oauth2/revoke"
  export KEDGR_E2E_CLOUDFLARE_API_BASE="$origin/client/v4"
  export KEDGR_E2E_CLOUDFLARE_CALLBACK_URL="$callback"
}

# d ARGS: the docker CLI against the isolated daemon. DOCKER_CONFIG is the harness's own (empty) config, so the CLI never
# asks the credential helper that the user's Windows-side config names, which does not exist in WSL.
d() {
  if [ -n "${D_TIMEOUT:-}" ]; then
    DOCKER_CONFIG=$E2E_ROOT/docker-config timeout --kill-after=1s "${D_TIMEOUT}s" "$DOCKER_BIN" --host "unix://$SOCK" "$@"
  else
    DOCKER_CONFIG=$E2E_ROOT/docker-config "$DOCKER_BIN" --host "unix://$SOCK" "$@"
  fi
}

# container_image_inventory reads container IDs and image IDs from one Docker snapshot, including stopped containers.
container_image_inventory() {
  local inventory
  inventory=$(curl --noproxy '*' --unix-socket "$SOCK" --fail --silent --show-error --max-time 30 'http://localhost/containers/json?all=1') || return 1
  jq -e 'type == "array" and all(.[]; (.Id | type == "string" and length > 0) and (.ImageID | type == "string" and length > 0))' <<< "$inventory" >/dev/null || return 1
  printf '%s\n' "$inventory"
}

# A partial listing cannot prove a name is free.
refuse_existing_fixture_name() {
  local kind=$1 name=$2 listing errors
  errors=$(mktemp "$E2E_ROOT/fixture-listing.XXXXXX") || return 1
  if ! listing=$(d "$kind" ls --format '{{.Name}}' 2>"$errors") || [ -s "$errors" ]; then
    printf 'fixture cannot list Docker %ss to check %s\n' "$kind" "$name" >&2
    cat "$errors" >&2
    rm -f "$errors"
    return 1
  fi
  rm -f "$errors"
  if grep -Fxq -- "$name" <<< "$listing"; then
    echo "fixture refuses existing unrecorded $kind $name" >&2
    return 1
  fi
}

refuse_existing_volume() { refuse_existing_fixture_name volume "$1"; }

# record_deploy PROJECT ENV [ARGS]: journal names before a deploy can create them, including on interruption.
record_deploy() (
  local project=$1 env=$2 dir=. app= arg kind name tmp pending combined lock existing
  shift 2
  for arg in "$@"; do [ "$arg" = --dry-run ] && return 0; done
  # Mirror the CLI lookup so the journal includes resources deployed from .kedgr.
  if [ ! -e kedgr.yml ] && [ ! -L kedgr.yml ] && [ -f .kedgr/kedgr.yml ]; then dir=.kedgr; fi
  while [ $# -gt 0 ]; do
    case $1 in
      --manifest-dir) shift; [ $# -gt 0 ] || return 0; dir=$1 ;;
      --manifest-dir=*) dir=${1#*=} ;;
      --version|--commit|--request-id|--project|--lock-wait) shift; [ $# -gt 0 ] || return 0 ;;
      --*) ;;
      *) [ -n "$app" ] || app=$1 ;;
    esac
    shift
  done
  [ -x "$NAMES_BIN" ] || { echo 'fixture-names is unavailable' >&2; return 1; }
  tmp=$(mktemp "$E2E_ROOT/fixture-names.XXXXXX") || return 1
  pending=$(mktemp "$E2E_ROOT/fixture-pending.XXXXXX") || { rm -f "$tmp"; return 1; }
  combined=$(mktemp "$E2E_ROOT/fixture-combined.XXXXXX") || { rm -f "$tmp" "$pending"; return 1; }
  trap 'rm -f "$tmp" "$pending" "$combined"' EXIT
  if ! "$NAMES_BIN" "$dir" "$project" "$env" "$app" > "$tmp"; then rm -f "$tmp"; return 0; fi
  exec {lock}>>"$E2E_ROOT/fixture-objects.lock" || return 1
  flock -x "$lock" || return 1
  touch "$E2E_ROOT/fixture-objects" || return 1
  while IFS=$'\t' read -r kind name; do
    [ -n "$name" ] || continue
    grep -Fxq -- "$kind"$'\t'"$name" "$E2E_ROOT/fixture-objects" && continue
    grep -Fxq -- "$kind"$'\t'"$name" "$pending" && continue
    case $kind in
      volume|service)
        refuse_existing_fixture_name "$kind" "$name" || return 1
        ;;
      compose)
        existing=$(d ps -aq --filter "label=com.docker.compose.project=$name") || { rm -f "$tmp"; return 1; }
        existing+=$(d network ls -q --filter "label=com.docker.compose.project=$name") || { rm -f "$tmp"; return 1; }
        existing+=$(d volume ls -q --filter "label=com.docker.compose.project=$name") || { rm -f "$tmp"; return 1; }
        if [ -n "$existing" ]; then
          echo "fixture refuses existing unrecorded $kind $name" >&2
          return 1
        fi
        ;;
      *) rm -f "$tmp"; return 1 ;;
    esac
    printf '%s\t%s\n' "$kind" "$name" >> "$pending" || return 1
  done < "$tmp"
  cat "$E2E_ROOT/fixture-objects" "$pending" > "$combined" || return 1
  mv -f "$combined" "$E2E_ROOT/fixture-objects" || return 1
  flock -u "$lock"
  exec {lock}>&-
)

# adm CMD [ARGS]: kedgr as the admin token. Flags go right after the command name, so a "-- cmd" tail stays last. It names only
# the environment, so it is right while one project has $ENVN; with a second project that has it, use env_cmd.
adm() { local c=$1; shift; [ "$c" != deploy ] || record_deploy "$PROJECT" "$ENVN" "$@" || return 1; "$BIN" "$c" -e "$ENVN" --config "$RUN/admin.json" "$@"; }

# ci CMD [ARGS]: kedgr as the agent token "ci" (scope deploy, agent: true), for approval scenarios. setup.sh makes it
# through the API.
ci() { local c=$1; shift; [ "$c" != deploy ] || record_deploy "$PROJECT" "$ENVN" "$@" || return 1; "$BIN" "$c" -e "$ENVN" --config "$RUN/ci.json" "$@"; }

# api_token NAME [FLAGS]: makes a token through the API as the admin token ("token create"), and prints its value. Nothing
# else is printed, so the caller can capture it.
api_token() {
  local out
  out=$(adm token create "$@" --json) || return 1
  printf '%s\n' "$out" | sed -n 's/^ *"token": "\(bty\.[^"]*\)".*/\1/p'
}

# make_ciadmin: makes the agent admin token "ci-admin" through the API, writes its CLI configuration ciadmin.json and its
# environment variable, and defines cia: kedgr as that token. It needs no restart of the agent.
make_ciadmin() {
  local t
  t=$(api_token ci-admin --scope admin --agent) || return 1
  case $t in bty.$PROJECT.$ENVN.*) ;; *) return 1 ;; esac
  printf "export KEDGR_CIADMIN_TOKEN='%s'\n" "$t" >> "$RUN/env.sh" || return 1
  export KEDGR_CIADMIN_TOKEN=$t
  printf '{"projects":{"%s":{"environments":{"%s":{"url":"http://%s","token_env":"KEDGR_CIADMIN_TOKEN"}}}}}\n' "$PROJECT" "$ENVN" "$AGENT_LISTEN" > "$RUN/ciadmin.json" || return 1
  cia() { local c=$1; shift; [ "$c" != deploy ] || record_deploy "$PROJECT" "$ENVN" "$@" || return 1; "$BIN" "$c" -e "$ENVN" --config "$RUN/ciadmin.json" "$@"; }
}

# curl_local ARGS: curl to the loopback fakes and the registry, never through a proxy.
curl_local() { curl --noproxy '*' -sS "$@"; }

# stamped OUT VERSION TREE: builds TREE's command, named after TREE's module, stamped with VERSION, or fails and keeps no
# partial file. A tree from before the rename to Kedgr has another module name; reading it from go.mod keeps -X effective,
# because the linker ignores -X for a package that does not exist (cmd/link/internal/ld/data.go:1240-1242).
stamped() {
  local out=$1 version=$2 tree=$3 module
  module=$(sed -n 's/^module \([A-Za-z0-9_.-]*\)\r\{0,1\}$/\1/p' "$tree/go.mod")
  [ -n "$module" ] && [ -d "$tree/cmd/$module" ] || { echo "cannot read the module of $tree" >&2; return 1; }
  if (cd "$tree" && "$GO" build -buildvcs=false -ldflags "-X $module/internal/version.Version=$version" -o "$out.new" "./cmd/$module"); then
    mv -f "$out.new" "$out"
  else
    rm -f "$out.new"; echo "build of $version from $tree failed" >&2; return 1
  fi
}

# owned PIDFILE BINARY: true when PIDFILE holds the pid of a live process that runs BINARY. A stale pid file can name a
# reused pid, so the command line is checked too. A zombie has an empty command line and counts as gone.
owned() {
  local pid cmd
  [ -f "$1" ] || return 1
  pid=$(cat "$1") || return 1
  [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ] || return 1
  # The process may exit between the test and the read; the redirect is silenced so that race prints nothing.
  cmd=$(tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline") || return 1
  case $cmd in
    *"$2"*) return 0 ;;
  esac
  return 1
}

# ended PID: true once PID has closed its files: it is gone, or a zombie with no other thread left. Its command line
# empties before its sockets close, so owned turns false while it may still listen.
ended() {
  local status
  status=$(cat "/proc/$1/status" 2>/dev/null) || return 0
  [[ $status == *$'\nState:\tZ'*$'\nThreads:\t1\n'* ]]
}

# await_end PID: waits up to 10 s for PID to end.
await_end() {
  local i
  for i in $(seq 1 50); do
    ended "$1" && return 0
    sleep 0.2
  done
  return 1
}

# stop_proc PIDFILE BINARY: asks the process to exit (SIGTERM), waits up to 10 s, then kills it. It returns once the
# process has ended. One that outlives the kill keeps its pid file and fails the call.
stop_proc() {
  local pid
  if ! owned "$1" "$2"; then
    rm -f "$1"
    return 0
  fi
  pid=$(cat "$1")
  kill -TERM "$pid" 2>/dev/null
  if ! await_end "$pid"; then
    kill -KILL "$pid" 2>/dev/null
    await_end "$pid" || { echo "$2 (pid $pid) still runs after SIGKILL" >&2; return 1; }
  fi
  rm -f "$1"
}

# free_listen ADDR WHAT: fails when something listens on ADDR, naming the process when it is readable. A process left
# from an earlier run answers like a new one, so waiting for an answer cannot tell them apart. Only the pid and the
# executable are printed: the arguments of another process may hold a secret, and CI logs are public.
free_listen() {
  local listing pid by='a process this user cannot read'
  listing=$(ss -Hltnp "sport = :${1##*:}") || { echo "$2: cannot list the listeners to check $1" >&2; return 1; }
  # A wildcard listener holds the port on every address.
  listing=$(awk -v a="$1" -v p="${1##*:}" '$4 == a || $4 == "0.0.0.0:" p || $4 == "*:" p || $4 == "[::]:" p' <<<"$listing")
  [ -n "$listing" ] || return 0
  if [[ $listing =~ pid=([0-9]+) ]]; then
    pid=${BASH_REMATCH[1]}
    by="pid $pid ($(readlink "/proc/$pid/exe" 2>/dev/null || cat "/proc/$pid/comm" 2>/dev/null))"
  fi
  echo "$2: $1 is already in use by $by" >&2
  return 1
}

# spawn PIDFILE LOGFILE COMMAND [ARGS]: starts COMMAND detached in its own session, appends its output to LOGFILE and
# writes its pid to PIDFILE. The shell execs the command, so the recorded pid is the command's own. It starts nothing
# when the address COMMAND would listen on is held: that of a first argument -listen, or of an agent's --config.
spawn() {
  local pidfile=$1 logfile=$2 addr=
  shift 2
  case "${2:-} ${3:-}" in
    '-listen '*) addr=$3 ;;
    'agent --config')
      addr=$(jq -r '.listen // empty' "$4") && [ -n "$addr" ] ||
        { echo "${1##*/}: cannot read listen from $4" >&2; return 1; } ;;
  esac
  [ -z "$addr" ] || free_listen "$addr" "${1##*/}" || return 1
  setsid sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$pidfile" "$@" >>"$logfile" 2>&1 </dev/null &
}

# wait_for WHAT COMMAND [ARGS]: runs COMMAND every 0.25 s for up to 15 s until it succeeds.
wait_for() {
  local what=$1 i
  shift
  for i in $(seq 1 60); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "$what did not come up (logs in $LOG)" >&2
  return 1
}

prepare_cluster_fixture() (
  umask 077
  set -o noclobber
  mkdir -p "$1/state" && head -c 32 /dev/urandom > "$1/key"
)

# fixture_server prints the server that every fixture agent on this daemon names in its configuration: the daemon's
# name from docker info, lowercased, with each character outside the server grammar turned into -. Every run that shares
# the daemon names the same server, so no fixture agent replaces another's kedgr.server label on the shared node.
fixture_server() {
  local name
  name=$(d info --format '{{.Name}}') || return 1
  name=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_-' '-' | sed 's/^[_-]*//' | cut -c1-63)
  case $name in
    [a-z0-9]*) printf '%s\n' "$name" ;;
    *) echo "docker info names no usable server" >&2; return 1 ;;
  esac
}

# write_agent_config keeps the cluster block and writes the hosted fragments in name order.
write_agent_config() {
  local f sep= cluster server
  server=$(fixture_server) || return 1
  if [ -f "$RUN/agent.json" ]; then
    cluster=$(jq -ce '.cluster' "$RUN/agent.json") || return 1
  else
    cluster=$(jq -cn --arg dir "$RUN/cluster" '{state_dir: ($dir + "/state"), key_file: ($dir + "/key")}') || return 1
  fi
  {
    printf '{"server":"%s","listen":"%s","docker_socket":"%s","telegram_api_url":"http://%s","compose_command":["%s"],"cluster":%s,"environments":[' \
      "$server" "$AGENT_LISTEN" "$SOCK" "$TG_LISTEN" "$COMPOSE_BIN" "$cluster"
    for f in "$RUN"/environments.d/*.json; do
      [ -f "$f" ] || continue
      printf '%s' "$sep"
      tr -d '\n' < "$f"
      sep=,
    done
    printf ']}\n'
  } > "$RUN/agent.json.new" && chmod 600 "$RUN/agent.json.new" && mv -f "$RUN/agent.json.new" "$RUN/agent.json"
}

# write_fragment PROJECT ENV STATE_DIR KEY_FILE TOKEN_ENTRY: writes the fragment of one hosted environment of agent.json.
write_fragment() {
  mkdir -p "$RUN/environments.d" || return 1
  printf '{"project":"%s","environment":"%s","state_dir":"%s","key_file":"%s","tokens":[%s]}\n' "$1" "$2" "$3" "$4" "$5" \
    > "$RUN/environments.d/$1-$2.json"
}

# create_environment_network records the exact network before creating it, so interrupted setup can remove it.
create_environment_network() (
  local name=$1 lock
  mkdir -p "$E2E_ROOT" || return 1
  exec {lock}>>"$E2E_ROOT/fixture-objects.lock" || return 1
  flock -x "$lock" || return 1
  refuse_existing_fixture_name network "$name" || return 1
  printf 'network\t%s\n' "$name" >> "$E2E_ROOT/fixture-objects" || return 1
  d network create --driver overlay --attachable --opt encrypted --label "kedgr-e2e.fixture=$FIXTURE_ID" "$name" >/dev/null || return 1
)

# network_call bounds each Docker request by the same cleanup deadline.
network_call() {
  local deadline=$1 remaining
  shift
  remaining=$((deadline - SECONDS))
  [ "$remaining" -gt 0 ] || return 124
  D_TIMEOUT=$remaining d "$@"
}

# start_network_events gives cleanup a child it can always stop and reap.
start_network_events() {
  DOCKER_CONFIG=$E2E_ROOT/docker-config "$DOCKER_BIN" --host "unix://$SOCK" events --since "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --filter type=network --filter "network=$1" --filter event=disconnect --filter event=destroy --format '{{.Action}}' > "$2" 2>> "$3" &
  events_pid=$!
}

# remove_environment_network waits on Docker events so an attached endpoint can detach before a retry.
remove_environment_network() (
  local id=$1 limit=${2:-120} work events_fd events_pid event remaining deadline listing removed last_error= attempt_error status
  work=$(mktemp -d "$E2E_ROOT/network-wait.XXXXXX") || return 1
  mkfifo "$work/events" || { rmdir "$work"; return 1; }
  trap '[ -z "${events_pid:-}" ] || { kill -KILL "$events_pid" 2>/dev/null || :; wait "$events_pid" 2>/dev/null || :; }; rm -f "$work/events" "$work/error"; rmdir "$work"' EXIT
  deadline=${3:-$((SECONDS + limit))}
  exec {events_fd}<>"$work/events"
  start_network_events "$id" "$work/events" "$work/error"
  list_networks() {
    if listing=$(network_call "$deadline" network ls --no-trunc --format '{{.ID}}' 2>"$work/error"); then return 0; else status=$?; fi
    local list_error
    list_error=$(cat "$work/error")
    [ -z "$list_error" ] || last_error=$list_error
    if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
      echo "network $id cleanup timed out: $last_error" >&2
    else
      echo "network $id cleanup could not list networks: $last_error" >&2
    fi
    return 1
  }
  while :; do
    : > "$work/error"
    removed=0
    if network_call "$deadline" network rm "$id" > /dev/null 2>"$work/error"; then
      removed=1
    else
      status=$?
      attempt_error=$(cat "$work/error")
      [ -z "$attempt_error" ] || last_error=$attempt_error
      if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
        echo "network $id cleanup timed out: $last_error" >&2
        return 1
      fi
    fi
    list_networks || return 1
    if ! grep -Fxq -- "$id" <<<"$listing"; then return 0; fi
    if [ "$removed" = 0 ] && ! grep -Eqi 'in use|active endpoints|network( [[:alnum:]_.-]+)? not found|no such network' <<<"$last_error"; then
      echo "network $id removal failed: $last_error" >&2
      return 1
    fi
    while :; do
      remaining=$((deadline - SECONDS))
      if [ "$remaining" -le 0 ] || ! IFS= read -r -t "$remaining" event <&"$events_fd"; then
        echo "network $id cleanup timed out: $last_error" >&2
        return 1
      fi
      if [ "$event" = destroy ] || [ "$event" = disconnect ]; then
        list_networks || return 1
        if ! grep -Fxq -- "$id" <<<"$listing"; then return 0; fi
        break
      fi
    done
  done
)

# env_dir PROJECT ENV: the manifest directory of a hosted environment of the fixture: $MAN for the first, $MAN-PROJECT-ENV for
# one that add_environment made.
env_dir() {
  if [ "$1" = "$PROJECT" ] && [ "$2" = "$ENVN" ]; then
    printf '%s\n' "$MAN"
  else
    printf '%s-%s-%s\n' "$MAN" "$1" "$2"
  fi
}

# env_var PROJECT ENV: the name of the variable that holds the admin token of a hosted environment that add_environment made.
env_var() { printf 'KEDGR_ADMIN_TOKEN_%s' "$(printf '%s_%s' "$1" "$2" | tr 'a-z-' 'A-Z_')"; }

# add_environment PROJECT ENV: adds a hosted environment to the agent and restarts it. It makes a key, a state directory
# $RUN/state-PROJECT-ENV, an admin token (as setup.sh does for the first), the fragment of agent.json, a manifest directory
# $MAN-PROJECT-ENV with the base manifest of that project, and an entry of the CLI configuration $RUN/admin.json. The token is in
# the variable env_var names, and in env.sh.
add_environment() {
  local project=$1 env=$2 var out token entry state
  var=$(env_var "$project" "$env")
  state=$RUN/state-$project-$env
  out=$("$BIN" agent token --project "$project" -e "$env" --name admin --scope admin) || return 1
  token=$(printf '%s\n' "$out" | sed -n 's/^token: //p')
  entry=$(printf '%s\n' "$out" | sed -n '3p')
  case $token in bty.$project.$env.*) ;; *) return 1 ;; esac
  case $entry in \{*) ;; *) return 1 ;; esac
  printf "export %s='%s'\n" "$var" "$token" >> "$RUN/env.sh" || return 1
  export "$var=$token"
  (umask 077 && mkdir -p "$state" && head -c 32 /dev/urandom > "$RUN/key-$project-$env") || return 1
  create_environment_network "$project-$env" || return 1
  write_fragment "$project" "$env" "$state" "$RUN/key-$project-$env" "$entry" || return 1
  mkdir -p "$(env_dir "$project" "$env")" && PROJECT=$project base_manifest > "$(env_dir "$project" "$env")/kedgr.yml" || return 1
  "$BIN" context add --project "$project" -e "$env" --url "http://$AGENT_LISTEN" --token-env "$var" --config "$RUN/admin.json" >/dev/null || return 1
  stop_agent
  write_agent_config || return 1
  start_agent
}

# env_cmd PROJECT ENV CMD [ARGS]: kedgr as the admin of that hosted environment, run from its manifest directory so the project
# is the manifest's and the command is never ambiguous. Flags go right after the command name, as adm does.
env_cmd() {
  local project=$1 env=$2 c=$3
  shift 3
  (cd "$(env_dir "$project" "$env")" && { [ "$c" != deploy ] || record_deploy "$project" "$env" "$@"; } && "$BIN" "$c" -e "$env" --project "$project" --config "$RUN/admin.json" "$@")
}

# start_agent: starts the agent and waits until /healthz answers, after the agent has attempted every hosted environment.
# /healthz needs no token and names no environment. It gives up early when the process has died.
start_agent() {
  local i
  spawn "$RUN/agent.pid" "$LOG/agent.log" "$BIN" agent --config "$RUN/agent.json" || return 1
  for i in $(seq 1 120); do
    if curl_local -f -o /dev/null "http://$AGENT_LISTEN/healthz" 2>/dev/null; then
      return 0
    fi
    if [ -s "$RUN/agent.pid" ] && ! owned "$RUN/agent.pid" "$BIN"; then
      break
    fi
    sleep 0.25
  done
  echo "agent did not answer (logs in $LOG/agent.log)" >&2
  return 1
}

# Scenarios run release and overlay builds as this agent too, so it is known by its configuration under $RUN.
stop_agent() { stop_proc "$RUN/agent.pid" "agent --config $RUN/"; }

# start_agent2: starts a second agent on the same Docker daemon with one hosted environment
# ($PROJECT, ${ENVN}c, state $RUN/state2, its own key, admin token and network). Writes $RUN/agent2.json
# and $RUN/agent2.pid, and adds the environment to $RUN/admin.json at http://$AGENT2_LISTEN.
start_agent2() {
  local env=${ENVN}c var out token entry network i child server
  var=$(env_var "$PROJECT" "$env")
  network=$PROJECT-$env
  out=$("$BIN" agent token --project "$PROJECT" -e "$env" --name admin --scope admin) || return 1
  token=$(printf '%s\n' "$out" | sed -n 's/^token: //p')
  entry=$(printf '%s\n' "$out" | sed -n '3p')
  case $token in bty.$PROJECT.$env.*) ;; *) return 1 ;; esac
  case $entry in \{*) ;; *) return 1 ;; esac
  printf "export %s='%s'\n" "$var" "$token" >> "$RUN/env.sh" || return 1
  export "$var=$token"
  (umask 077 && mkdir -p "$RUN/state2" && head -c 32 /dev/urandom > "$RUN/state2.key" && chmod 600 "$RUN/state2.key") || return 1
  prepare_cluster_fixture "$RUN/cluster2" || return 1
  create_environment_network "$network" || return 1
  server=$(fixture_server) || return 1
  {
    printf '{"server":"%s","listen":"%s","docker_socket":"%s","telegram_api_url":"http://%s","compose_command":["%s"],"cluster":{"state_dir":"%s","key_file":"%s"},"environments":[' \
      "$server" "$AGENT2_LISTEN" "$SOCK" "$TG_LISTEN" "$COMPOSE_BIN" "$RUN/cluster2/state" "$RUN/cluster2/key"
    printf '{"project":"%s","environment":"%s","state_dir":"%s","key_file":"%s","network":"%s","tokens":[%s]}' \
      "$PROJECT" "$env" "$RUN/state2" "$RUN/state2.key" "$network" "$entry"
    printf ']}\n'
  } > "$RUN/agent2.json.new" && chmod 600 "$RUN/agent2.json.new" && mv -f "$RUN/agent2.json.new" "$RUN/agent2.json" || return 1
  "$BIN" context add --project "$PROJECT" -e "$env" --url "http://$AGENT2_LISTEN" --token-env "$var" --config "$RUN/admin.json" >/dev/null || return 1
  # Record the child's pid in the parent at launch so an EXIT trap can stop it even if the
  # detached shell never manages to write the pid file itself.
  spawn "$RUN/agent2.pid" "$LOG/agent2.log" "$BIN" agent --config "$RUN/agent2.json" || return 1
  child=$!
  if ! printf '%s\n' "$child" >"$RUN/agent2.pid"; then
    kill -TERM "$child" 2>/dev/null || :
    wait "$child" 2>/dev/null || :
    rm -f "$RUN/agent2.pid"
    echo "could not record second agent pid" >&2
    return 1
  fi
  for i in $(seq 1 120); do
    if [ -s "$RUN/agent2.pid" ] && curl_local -f -o /dev/null "http://$AGENT2_LISTEN/healthz" 2>/dev/null; then
      return 0
    fi
    if [ -s "$RUN/agent2.pid" ] && ! owned "$RUN/agent2.pid" "$BIN"; then
      break
    fi
    sleep 0.25
  done
  echo "second agent did not answer (logs in $LOG/agent2.log)" >&2
  return 1
}

stop_agent2() { stop_proc "$RUN/agent2.pid" "$BIN"; }

# start_hook: starts the fake webhook and waits until it answers. It records to $RUN/hook-requests.jsonl.
start_hook() {
  spawn "$RUN/hook.pid" "$LOG/webhook.log" "$HOOK_BIN" -listen "$HOOK_LISTEN" -requests "$RUN/hook-requests.jsonl" || return 1
  wait_for "fakewebhook" curl_local -f -o /dev/null "http://$HOOK_LISTEN/_fake/requests"
}

stop_hook() { stop_proc "$RUN/hook.pid" "$HOOK_BIN"; }

# start_s3: starts the fake S3 server with the bucket $S3_BUCKET and waits until it answers. Its data is in memory, so each run
# of the fixture starts empty.
start_s3() {
  spawn "$RUN/s3.pid" "$LOG/fakes3.log" "$S3_BIN" -listen "$S3_LISTEN" -bucket "$S3_BUCKET" || return 1
  wait_for "fakes3" curl_local -f -o /dev/null "http://$S3_LISTEN/_fake/objects"
}

stop_s3() { stop_proc "$RUN/s3.pid" "$S3_BIN"; }

# s3_objects PREFIX: the objects of the fake S3 under PREFIX, as JSON.
s3_objects() { curl_local "http://$S3_LISTEN/_fake/objects?prefix=$1"; }

# start_fakes: starts the fake Telegram, the fake OTLP receiver, the fake webhook and the fake S3, and waits until all answer.
start_fakes() {
  spawn "$RUN/tg.pid" "$LOG/telegram.log" "$TG_BIN" -listen "$TG_LISTEN" -token-file "$RUN/tg-token" -messages "$RUN/tg-messages.json" || return 1
  spawn "$RUN/otlp.pid" "$LOG/otlp.log" "$OTLP_BIN" -listen "$OTLP_LISTEN" -summary "$RUN/otlp-summary.json" -expect-authorization-file "$RUN/otlp-auth" || return 1
  wait_for "faketelegram" curl_local -f -o /dev/null "http://$TG_LISTEN/_fake/messages" || return 1
  wait_for "fakeotlp" curl_local -o /dev/null "http://$OTLP_LISTEN/" || return 1
  start_hook || return 1
  start_s3 || return 1
}

stop_fakes() {
  stop_proc "$RUN/tg.pid" "$TG_BIN"
  stop_proc "$RUN/otlp.pid" "$OTLP_BIN"
  stop_hook
  stop_s3
}

# hook_requests: the requests the fake webhook recorded, as one JSON array.
hook_requests() { curl_local "http://$HOOK_LISTEN/_fake/requests"; }

# hook_reset: clears the fake webhook's record.
hook_reset() { curl_local -X POST "http://$HOOK_LISTEN/_fake/reset" >/dev/null; }

# tg_messages: the messages the fake Telegram recorded, as JSON.
tg_messages() { curl_local "http://$TG_LISTEN/_fake/messages"; }

# tg_reset: clears the fake Telegram's record.
tg_reset() { curl_local -X POST "http://$TG_LISTEN/_fake/reset" >/dev/null; }

# service_spec NAME: the Swarm service spec as JSON, for example service_spec "$PROJECT-$ENVN-web-main".
service_spec() { d service inspect --format '{{json .Spec}}' "$1"; }

# The container helpers below, up to started_containers, read the service that the scenario names in $svc.

# running_containers: "ID SLOT HEALTH STARTED" of each running container of the service, or a failure.
running_containers() {
  local ids
  ids=$(d ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$svc") || return 1
  [ -n "$ids" ] || return 0
  # shellcheck disable=SC2086
  d inspect --format '{{.Id}} {{index .Config.Labels "com.docker.swarm.task.name"}} {{.State.Health.Status}} {{.State.StartedAt}}' $ids |
    awk '{ n = split($2, name, "."); print $1, name[n - 1], $3, $4 }' | sort
}

# only_healthy_running: succeeds when exactly 3 containers run and all are healthy.
only_healthy_running() {
  local list
  list=$(running_containers) || return 1
  [ "$(awk '$3 == "healthy" { n++ } END { print NR, n + 0 }' <<<"$list")" = "3 3" ]
}

# watch_containers FILE: streams "ID TASK ACTION" of the service's containers to FILE, from before the next deploy, until
# stop_watcher. It runs docker without d, whose subshell would be the process that stop_watcher kills.
watch_containers() {
  local since
  since=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
  events=$1
  DOCKER_CONFIG=$E2E_ROOT/docker-config "$DOCKER_BIN" --host "unix://$SOCK" events --since "$since" --filter type=container --filter "label=com.docker.swarm.service.name=$svc" \
    --format '{{.Actor.ID}} {{index .Actor.Attributes "com.docker.swarm.task.name"}} {{.Action}}' >"$events" 2>"$events.err" </dev/null &
  watcher=$!
}

stop_watcher() {
  [ -n "${watcher:-}" ] || return 0
  kill "$watcher" 2>/dev/null
  wait "$watcher" 2>/dev/null
  watcher=
}

# event_line ID ACTION: the number of the first line with that action of the container, or nothing.
event_line() { awk -v id="$1" -v action="$2" '$1 == id { line = $0; sub(/^[^ ]+ [^ ]+ /, "", line); if (line == action && !found) found = NR } END { if (found) print found }' "$events"; }

# all_died IDS: succeeds when the watcher has read the die event of each container.
all_died() {
  local id
  for id in $1; do [ -n "$(event_line "$id" die)" ] || return 1; done
}

# started_containers: "ID SLOT" of each container of the service that started since the watcher began, in order.
started_containers() { awk '$3 == "start" && NF == 3 { n = split($2, name, "."); print $1, name[n - 1] }' "$events"; }

# write_manifest: writes $MAN/kedgr.yml from stdin and removes stale overlays (kedgr.<env>.yml).
write_manifest() {
  mkdir -p "$MAN"
  rm -f "$MAN"/kedgr.*.yml
  cat > "$MAN/kedgr.yml"
}

# base_manifest: prints the default manifest with one image app "web" from the
# e2e registry, and one role "main" with a health check that always passes.
base_manifest() {
  cat <<YML
project: $PROJECT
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
YML
}

# service_gone NAME ERRFILE: 0 if the service is confirmed absent, 1 if it is present, 2 if the lookup
# failed. Absence is only confirmed when docker service inspect answers "not found" / "no such service",
# or when an exact-name listing succeeds and returns no match. Any other error is a lookup failure.
service_gone() {
  local name=$1 err=$2 listing
  if d service inspect "$name" >/dev/null 2>"$err"; then
    return 1
  fi
  if grep -Eqi 'no such service|not found' "$err"; then
    return 0
  fi
  # Inspect failed for a reason other than not-found. An exact-name listing that succeeds
  # with no match can still confirm absence; a listing error is a cleanup failure.
  if ! listing=$(d service ls --format '{{.Name}}' 2>"$err"); then
    return 2
  fi
  if grep -Fxq -- "$name" <<<"$listing"; then
    return 1
  fi
  return 0
}

# purge_fixture: stops both agents and the fakes, then removes what this harness made on the daemon: Swarm services
# and containers of the first agent's hosted environments, the $REG_NAME container, and objects recorded in the
# fixture's ledger (including the second agent's services, journaled by name so a leftover agent2.json cannot
# delete another fixture's workloads in the same project/environment scope).
purge_fixture() {
  local i v f project env state kind name lock tmp owner listing labels escaped id network_name deadline status lookup_error failed=0
  local out last_rm_error
  local -a ids owners
  local volumes="" projects="" networks="" services=""
  stop_agent
  stop_agent2
  stop_fakes
  owners=("$PROJECT"$'\t'"$ENVN")
  for f in "$RUN"/environments.d/*.json; do
    [ -f "$f" ] || continue
    IFS=$'\t' read -r project env state < <(jq -r 'select((.project | type) == "string" and (.environment | type) == "string" and (.state_dir | type) == "string") | [.project, .environment, .state_dir] | @tsv' "$f" 2>/dev/null) || continue
    if [[ $project =~ ^[a-z0-9][a-z0-9_-]*$ && $env =~ ^[a-z0-9][a-z0-9-]*$ && $state == "$RUN"/* ]]; then
      owners+=("$project"$'\t'"$env")
    fi
  done
  mkdir -p "$E2E_ROOT" || return 1
  exec {lock}>>"$E2E_ROOT/fixture-objects.lock" || return 1
  flock -x "$lock" || return 1
  tmp=$(mktemp "$E2E_ROOT/fixture-cleanup.XXXXXX") || return 1
  if [ -f "$E2E_ROOT/fixture-objects" ]; then
    while IFS=$'\t' read -r kind name; do
      case $kind in
        volume) volumes+=$'\n'"$name" ;;
        compose) projects+=$'\n'"$name" ;;
        network) networks+=$'\n'"$name" ;;
        service) services+=$'\n'"$name" ;;
        *) printf 'cleanup: unknown ledger kind %q in fixture-objects entry %q\n' "$kind" "$kind"$'\t'"$name" >&2; failed=1 ;;
      esac
    done < "$E2E_ROOT/fixture-objects"
  fi
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    service_gone "$name" "$tmp"
    status=$?
    last_rm_error=
    if [ "$status" -eq 1 ]; then
      out=$(d service rm "$name" 2>&1 >/dev/null) || last_rm_error=${out//$'\n'/ }
    elif [ "$status" -eq 2 ]; then
      lookup_error=$(cat "$tmp")
      echo "service $name lookup failed: ${lookup_error//$'\n'/ }" >&2
      failed=1
      continue
    fi
    for i in {0..60}; do
      service_gone "$name" "$tmp"
      status=$?
      if [ "$status" -ne 1 ] || [ "$i" -eq 60 ]; then
        break
      fi
      sleep 0.5
    done
    if [ "$status" -eq 1 ]; then
      echo "cleanup: service $name still present (last removal error: ${last_rm_error:-none})" >&2
      failed=1
    elif [ "$status" -eq 2 ]; then
      lookup_error=$(cat "$tmp")
      echo "service $name lookup failed: ${lookup_error//$'\n'/ }" >&2
      failed=1
    fi
  done <<< "$services"
  for owner in "${owners[@]}"; do
    IFS=$'\t' read -r project env <<< "$owner"
    if ! listing=$(d service ls -q --filter "label=kedgr.project=$project" --filter "label=kedgr.environment=$env" 2>"$tmp"); then
      lookup_error=$(cat "$tmp")
      echo "cleanup: could not list services of $project/$env: ${lookup_error//$'\n'/ }" >&2
      failed=1
      continue
    fi
    ids=(); [ -z "$listing" ] || mapfile -t ids <<< "$listing"
    last_rm_error=
    if [ ${#ids[@]} -gt 0 ]; then
      out=$(d service rm "${ids[@]}" 2>&1 >/dev/null) || last_rm_error=${out//$'\n'/ }
    fi
    for i in {0..60}; do
      if ! listing=$(d service ls -q --filter "label=kedgr.project=$project" --filter "label=kedgr.environment=$env" 2>"$tmp"); then
        lookup_error=$(cat "$tmp")
        echo "cleanup: could not list services of $project/$env: ${lookup_error//$'\n'/ }" >&2
        failed=1
        break
      fi
      [ -z "$listing" ] && break
      if [ "$i" -eq 60 ]; then
        echo "cleanup: services of $project/$env still present: ${listing//$'\n'/ } (last removal error: ${last_rm_error:-none})" >&2
        failed=1
        break
      fi
      sleep 0.5
    done
    last_rm_error=
    for i in {0..60}; do
      if ! listing=$(d ps -aq --filter "label=kedgr.project=$project" --filter "label=kedgr.environment=$env" 2>"$tmp"); then
        lookup_error=$(cat "$tmp")
        echo "cleanup: could not list containers of $project/$env: ${lookup_error//$'\n'/ }" >&2
        failed=1
        break
      fi
      [ -z "$listing" ] && break
      if [ "$i" -eq 60 ]; then
        echo "cleanup: containers of $project/$env still present: ${listing//$'\n'/ } (last removal error: ${last_rm_error:-none})" >&2
        failed=1
        break
      fi
      mapfile -t ids <<< "$listing"
      out=$(d rm -f "${ids[@]}" 2>&1 >/dev/null) || last_rm_error=${out//$'\n'/ }
      sleep 0.5
    done
  done

  d rm -fv "$REG_NAME" >/dev/null 2>&1

  # References under the e2e registry: tags left by an interrupted setup, and the digest references that stay once a tag is
  # removed. They are removed by name, never by image id, so an image that a source tag also names keeps its source tag.
  d images --no-trunc --digests --format '{{.Repository}} {{.Tag}} {{.Digest}}' |
    awk -v p="$REG/e2e/" 'index($1, p) == 1 { if ($2 == "<none>") print $1 "@" $3; else print $1 ":" $2 }' |
    while read -r ref; do d rmi "$ref" >/dev/null 2>&1; done

  # The ledger survives a removed Compose working directory and failed cleanup.
  while IFS= read -r project; do
    [ -n "$project" ] || continue
    last_rm_error=
    for i in {0..60}; do
      if ! listing=$(d ps -aq --filter "label=com.docker.compose.project=$project" 2>"$tmp"); then
        lookup_error=$(cat "$tmp")
        echo "cleanup: could not list containers of Compose project $project: ${lookup_error//$'\n'/ }" >&2
        failed=1
        break
      fi
      [ -z "$listing" ] && break
      if [ "$i" -eq 60 ]; then
        echo "cleanup: containers of Compose project $project still present: ${listing//$'\n'/ } (last removal error: ${last_rm_error:-none})" >&2
        failed=1
        break
      fi
      while read -r v; do
        out=$(d rm -f "$v" 2>&1 >/dev/null) || last_rm_error=${out//$'\n'/ }
      done <<< "$listing"
      sleep 0.5
    done
    if ! listing=$(d network ls -q --filter "label=com.docker.compose.project=$project" 2>"$tmp"); then
      lookup_error=$(cat "$tmp")
      echo "cleanup: could not list networks of Compose project $project: ${lookup_error//$'\n'/ }" >&2
      failed=1
    elif [ -n "$listing" ]; then
      while read -r v; do
        if ! out=$(d network rm "$v" 2>&1 >/dev/null); then
          if ! listing=$(d network ls -q --filter "label=com.docker.compose.project=$project" 2>"$tmp"); then
            lookup_error=$(cat "$tmp")
            echo "cleanup: could not confirm removal of Compose network $v in $project: ${lookup_error//$'\n'/ }" >&2
            failed=1
          elif grep -Fxq -- "$v" <<<"$listing"; then
            echo "cleanup: Compose network $v in $project still present (removal error: ${out//$'\n'/ })" >&2
            failed=1
          fi
        fi
      done <<< "$listing"
    fi
    if ! listing=$(d volume ls -q --filter "label=com.docker.compose.project=$project" 2>"$tmp"); then
      lookup_error=$(cat "$tmp")
      echo "cleanup: could not list volumes of Compose project $project: ${lookup_error//$'\n'/ }" >&2
      failed=1
    elif [ -n "$listing" ]; then
      while read -r v; do
        if ! out=$(d volume rm "$v" 2>&1 >/dev/null); then
          echo "cleanup: could not remove Compose volume $v in $project: ${out//$'\n'/ }" >&2
          failed=1
        fi
      done <<< "$listing"
    fi
  done <<< "$projects"
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    escaped=${name//./\\.}
    if ! listing=$(d volume ls --filter "name=^${escaped}$" --format '{{.Name}} {{.Labels}}' 2>"$tmp"); then
      lookup_error=$(cat "$tmp")
      echo "cleanup: could not list volume $name: ${lookup_error//$'\n'/ }" >&2
      failed=1
    elif [ -n "$listing" ]; then
      while read -r v labels; do
        [ "$v" = "$name" ] || continue
        project=$(printf '%s\n' "$labels" | tr ',' '\n' | sed -n 's/^com.docker.compose.project=//p')
        if [ -z "$project" ]; then
          if ! out=$(d volume rm "$v" 2>&1 >/dev/null); then
            echo "cleanup: could not remove volume $v: ${out//$'\n'/ }" >&2
            failed=1
          fi
        fi
      done <<< "$listing"
    fi
  done <<< "$volumes"
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    deadline=$((SECONDS + ${1:-120}))
    if listing=$(network_call "$deadline" network ls --no-trunc --format '{{.ID}} {{.Name}}' 2>"$tmp"); then :; else
      lookup_error=$(cat "$tmp")
      echo "network $name lookup failed: ${lookup_error//$'\n'/ }" >&2; failed=1; continue
    fi
    while read -r id network_name; do
      [ "$network_name" = "$name" ] || continue
      if labels=$(network_call "$deadline" network inspect --format '{{index .Labels "kedgr-e2e.fixture"}}' "$id" 2>"$tmp"); then :; else
        status=$?
        lookup_error=$(cat "$tmp")
        if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
          echo "network $id lookup timed out: ${lookup_error//$'\n'/ }" >&2; failed=1; continue
        fi
        if listing=$(network_call "$deadline" network ls --no-trunc --format '{{.ID}}' 2>"$tmp"); then :; else
          lookup_error=$(cat "$tmp")
          echo "network $id lookup failed: ${lookup_error//$'\n'/ }" >&2; failed=1; continue
        fi
        if grep -Fxq -- "$id" <<<"$listing"; then
          echo "network $id inspection failed: ${lookup_error//$'\n'/ }" >&2; failed=1
        fi
        continue
      fi
      [ "$labels" = "$FIXTURE_ID" ] || continue
      if ! out=$(remove_environment_network "$id" "${1:-120}" "$deadline" 2>&1); then
        echo "cleanup: could not remove network $name ($id): ${out//$'\n'/ }" >&2
        failed=1
      fi
    done <<< "$listing"
  done <<< "$networks"
  rm -f "$tmp"
  [ "$failed" -ne 0 ] || rm -f "$E2E_ROOT/fixture-objects"
  flock -u "$lock"
  exec {lock}>&-
  [ "$failed" -eq 0 ]
}

# drive NAME COMMAND: runs COMMAND in a pseudo-terminal of 120 columns by 40 rows and plays the steps on stdin. The snapshots and
# the result of each step stay under $LOG/tui-NAME, which run.sh keeps with the logs of the scenario.
drive() {
  local name=$1 dir=$LOG/tui-$1
  rm -rf "$dir"
  mkdir -p "$dir"
  cat > "$dir/script.json"
  "$TUI_BIN" --command "$2" --size 120x40 --script "$dir/script.json" --out "$dir/out" --timeout 90s --redact-env KEDGR_ADMIN_TOKEN 2>&1
}

# Assertions. Each prints "  ok   NAME" or "  FAIL NAME: DETAIL" and counts the failures in E2E_FAILS.
E2E_FAILS=0

declare -A captured_diagnostics=()

capture_diagnostics() {
  local line id env project flag value i
  local -a words
  while IFS= read -r line; do
    [[ $line =~ ^diagnostics:\ kedgr\ diagnostics\ ([0-9a-f]{32})([[:space:]]|$) ]] || continue
    id=${BASH_REMATCH[1]}
    [[ ${captured_diagnostics[$id]+set} ]] && continue
    captured_diagnostics[$id]=1
    env=$ENVN
    project=$PROJECT
    read -r -a words <<<"$line"
    for ((i=4; i<${#words[@]}; i++)); do
      flag=${words[i]}
      case "$flag" in
        -e|--project)
          ((i+=1))
          value=${words[i]:-}
          case "$flag" in -e) env=$value ;; --project) project=$value ;; esac
          ;;
      esac
    done
    if ! "$BIN" diagnostics -e "$env" --config "$RUN/admin.json" "$id" --project "$project" --json >"$LOG/diagnostics-$id.json" 2>"$LOG/diagnostics-$id.err"; then
      printf '  diagnostics capture failed for %s (see diagnostics-%s.err)\n' "$id" "$id"
    fi
  done <<<"$1"
}

pass() { printf '  ok   %s\n' "$1"; }

fail() {
  printf '  FAIL %s: %s\n' "$1" "$2"
  E2E_FAILS=$((E2E_FAILS + 1))
  capture_diagnostics "$2"
}

# expect_absent LABEL KIND NAME: prove NAME is absent from a successful Docker listing of KIND
# (service, container with -a, network, volume, or image as repository@digest). Fail when the
# listing fails (showing Docker's error) or a line equals NAME exactly; pass otherwise.
expect_absent() {
  local label=$1 kind=$2 name=$3 listing errors
  local -a cmd
  errors=$(mktemp "$E2E_ROOT/absent-listing.XXXXXX") || {
    fail "$label" "cannot create a temp file for the listing"
    return 1
  }
  case $kind in
    service) cmd=(service ls --format '{{.Name}}') ;;
    container) cmd=(container ls -a --format '{{.Names}}') ;;
    network) cmd=(network ls --format '{{.Name}}') ;;
    volume) cmd=(volume ls --format '{{.Name}}') ;;
    image) cmd=(image ls --digests --no-trunc --format '{{.Repository}}@{{.Digest}}') ;;
    *)
      rm -f "$errors"
      fail "$label" "unknown Docker kind $kind"
      return 1
      ;;
  esac
  if ! listing=$(d "${cmd[@]}" 2>"$errors") || [ -s "$errors" ]; then
    fail "$label" "$(cat "$errors")"
    rm -f "$errors"
    return 1
  fi
  rm -f "$errors"
  if grep -Fxq -- "$name" <<<"$listing"; then
    fail "$label" "$name exists"
    return 1
  fi
  pass "$label"
}

# detail_block TEXT: shows the start of TEXT under a failure, so the FAIL line stays on one line.
detail_block() { capture_diagnostics "$1"; printf '%s\n' "$1" | sed -n '1,20p' | cut -c1-300 | sed 's/^/       | /'; }

# expect_eq NAME WANT GOT
expect_eq() {
  if [ "$2" = "$3" ]; then
    pass "$1"
  else
    capture_diagnostics "$3"
    fail "$1" "want '$2', got '$3'"
  fi
}

# expect_contains NAME HAYSTACK NEEDLE
expect_contains() {
  if [[ $2 == *"$3"* ]]; then
    pass "$1"
  else
    capture_diagnostics "$2"
    fail "$1" "does not contain '$3'"
    detail_block "$2"
  fi
}

# expect_not_contains NAME HAYSTACK NEEDLE
expect_not_contains() {
  if [[ $2 != *"$3"* ]]; then
    pass "$1"
  else
    capture_diagnostics "$2"
    fail "$1" "unexpectedly contains '$3'"
    detail_block "$2"
  fi
}

# expect_code NAME WANT_CODE GOT_CODE [OUTPUT]: OUTPUT, when given, is shown under a failure.
expect_code() {
  if [ "$2" = "$3" ]; then
    pass "$1"
  else
    capture_diagnostics "${4:-}"
    fail "$1" "exit $3, want $2"
    if [ -n "${4:-}" ]; then
      detail_block "$4"
    fi
  fi
}

# finish: the last line of every scenario. Exits 1 when any assertion failed, else 0.
finish() {
  if [ "$E2E_FAILS" -eq 0 ]; then
    echo "PASS $(basename "$0")"
    exit 0
  fi
  echo "FAIL $(basename "$0"): $E2E_FAILS assertion(s) failed"
  exit 1
}
