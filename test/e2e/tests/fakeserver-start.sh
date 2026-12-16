#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
# Each case runs `cmd_start` in a child process of this script (`run-start`), so it has a working set -e like
# `fakeserver.sh start`; the parent's `check_case ... || failed=1` turns errexit off for everything it runs.
if [ "${1:-}" != run-start ]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  export FS_HOME="$tmp/home" FS_NETWORK=start-test FS_SUBNET=172.31.250.0/24
  export FS_OWNER=start-test
fi
# shellcheck source=/dev/null
. "$ROOT/test/fakeserver/fakeserver.sh"

# The fixture home holds a stub ssh that answers at once, so no case reaches a real host or runs ssh-keygen.
# shellcheck disable=SC2329
ensure_home() {
  mkdir -p "$FS_HOME/.ssh" "$FS_HOME/bin"
  : >"$FS_HOME/.ssh/config"; : >"$FS_HOME/.ssh/known_hosts"
  printf 'ssh-ed25519 AAAA test\n' >"$FS_HOME/.ssh/id_ed25519.pub"
  printf '#!/bin/sh\nexit 0\n' >"$FS_HOME/bin/ssh"; chmod 755 "$FS_HOME/bin/ssh"
}

# Another run takes each address in $case_dir/taken after alloc_ip listed the network and before docker run, so the
# listing never shows it. Like Docker, a refused run leaves the container created.
# The sourced command functions invoke this replacement Docker wrapper indirectly.
# shellcheck disable=SC2317,SC2329
d() {
  printf '%s\n' "$*" >>"$case_dir/calls"
  case "$1 $2" in
    'image inspect' | 'volume create' | 'network inspect') return 0 ;;
    'exec '*) [[ "$*" != *is-system-running* ]] || printf 'running\n' ;;
    'ps -aq') [ ! -f "$case_dir/created" ] || printf 'created-id\n' ;;
    'volume inspect')
      if [[ "$*" == *berthy.fakeserver.owner* ]]; then printf '%s\n' "$FS_OWNER"; else printf '1\n'; fi
      ;;
    'run -d')
      local ip="$*" addr
      ip=${ip##*--ip }
      ip=${ip%% *}
      [ ! -f "$case_dir/created" ] || { printf 'docker: Error response from daemon: Conflict. The container name is already in use\n' >&2; return 125; }
      touch "$case_dir/created"
      if [ "$mode" = other-error ]; then
        printf 'docker: Error response from daemon: no space left on device\n' >&2; return 125
      fi
      while read -r addr; do
        if [ "$mode" = all-taken ] || [ "$addr" = "$ip" ]; then
          printf 'docker: Error response from daemon: failed to set up container networking: Address already in use\n' >&2
          return 125
        fi
      done <"$case_dir/taken"
      ;;
    'rm -f') [ "$3" = created-id ] && rm "$case_dir/created" ;;
    *) printf 'unexpected Docker call: %s\n' "$*" >&2; return 99 ;;
  esac
}

if [ "${1:-}" = run-start ]; then
  shift
  cmd_start "$@"
  exit 0
fi

# check_case MODE ok|fail RUN_ADDRESSES DIAGNOSTIC [IP]: RUN_ADDRESSES lists the --ip of each docker run, in order.
check_case() {
  local mode=$1 expected=$2 addresses=$3 diagnostic=$4 given=${5:-} output rc=0 runs
  local case_dir="$tmp/$mode"
  mkdir "$case_dir" || return 1
  : >"$case_dir/calls" || return 1
  printf '172.31.250.10\n' >"$case_dir/taken"
  mode=$mode case_dir=$case_dir bash "$0" run-start test-server ${given:+"$given"} \
    >"$case_dir/stdout" 2>"$case_dir/stderr" </dev/null || rc=$?
  output=$(cat "$case_dir/stdout")
  if { [ "$expected" = ok ] && [ "$rc" -ne 0 ]; } || { [ "$expected" = fail ] && [ "$rc" -eq 0 ]; }; then
    printf '%s: exit %s, want %s; %s\n' "$mode" "$rc" "$expected" "$(cat "$case_dir/stderr")" >&2
    return 1
  fi
  runs=$(sed -n 's/^run -d .*--ip \([^ ]*\) .*/\1/p' "$case_dir/calls" | tr '\n' ' ')
  [ "$runs" = "$addresses " ] || { printf '%s: docker run addresses "%s", want "%s "\n' "$mode" "$runs" "$addresses" >&2; return 1; }
  grep -Fq "$diagnostic" "$case_dir/stderr" || {
    printf '%s: wanted diagnostic "%s", got "%s"\n' "$mode" "$diagnostic" "$(cat "$case_dir/stderr")" >&2
    return 1
  }
  if [ "$expected" = ok ]; then
    local ip=${addresses##* }
    [ "$output" = "test-server up at $ip (systemd: running)" ] || { printf '%s: output "%s"\n' "$mode" "$output" >&2; return 1; }
    grep -Fxq "  HostName $ip" "$FS_HOME/.ssh/config" || { printf '%s: ssh config lacks %s\n' "$mode" "$ip" >&2; return 1; }
  fi
  printf 'PASS %s\n' "$mode"
}

failed=0
check_case taken-first ok '172.31.250.10 172.31.250.11' 'Address already in use' || failed=1
check_case explicit-taken fail '172.31.250.10' 'Address already in use' 172.31.250.10 || failed=1
check_case other-error fail '172.31.250.10' 'no space left on device' || failed=1
check_case all-taken fail '172.31.250.10 172.31.250.11 172.31.250.12 172.31.250.13 172.31.250.14' 'Address already in use' || failed=1
exit "$failed"
