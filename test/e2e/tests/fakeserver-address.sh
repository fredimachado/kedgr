#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export FS_HOME="$tmp/home" FS_NETWORK=address-test FS_SUBNET=172.31.250.0/24
export FS_NETWORK2=address-test-b FS_SUBNET2=172.31.251.0/24
export FS_OWNER=address-test
# shellcheck source=/dev/null
. "$ROOT/test/fakeserver/fakeserver.sh"

# The create loser sees the winner's network on its next inspect, without racing real processes.
# The sourced command functions invoke this replacement Docker wrapper indirectly.
# shellcheck disable=SC2317,SC2329
d() {
  printf '%s\n' "$*" >>"$case_dir/calls"
  case "$1 $2" in
    'ps -aq') printf 'container-id\n' ;;
    'container inspect')
      if [[ "$*" == *"$NETWORK2"* ]]; then
        [ ! -f "$case_dir/connected" ] || printf '172.31.251.23\n'
      else
        printf '172.31.250.23\n'
      fi
      ;;
    'network inspect') [ -f "$case_dir/network" ] && cat "$case_dir/network" ;;
    'network create')
      case "$mode" in
        fresh) printf 'bridge 1 %s\n' "$SUBNET2" >"$case_dir/network" ;;
        race-valid) printf 'bridge 1 %s\n' "$SUBNET2" >"$case_dir/network"; return 1 ;;
        race-driver) printf 'overlay 1 %s\n' "$SUBNET2" >"$case_dir/network"; return 1 ;;
        race-label) printf 'bridge 0 %s\n' "$SUBNET2" >"$case_dir/network"; return 1 ;;
        race-subnet) printf 'bridge 1 172.31.252.0/24\n' >"$case_dir/network"; return 1 ;;
        *) return 1 ;;
      esac
      ;;
    'network connect') touch "$case_dir/connected" ;;
    *) printf 'unexpected Docker call: %s\n' "$*" >&2; return 99 ;;
  esac
}

check_case() {
  local mode=$1 subnet=$2 expected=$3 diagnostic=${4:-} output rc=0
  local case_dir="$tmp/$mode"
  mkdir "$case_dir" || return 1
  : >"$case_dir/calls" || return 1
  case "$mode" in
    existing) printf 'bridge 1 %s\n' "$subnet" >"$case_dir/network" ;;
    existing-wrong) printf 'bridge 0 %s\n' "$subnet" >"$case_dir/network" ;;
  esac
  output=$(SUBNET2="$subnet" cmd_second_address test-server 2>"$case_dir/stderr") || rc=$?
  [ "$rc" -eq "$expected" ] || { printf '%s: exit %s, want %s; %s\n' "$mode" "$rc" "$expected" "$(cat "$case_dir/stderr")" >&2; return 1; }
  if [ "$expected" -eq 0 ]; then
    [ "$output" = 172.31.251.23 ] && [ -f "$case_dir/connected" ] || return 1
  else
    grep -Fq "$diagnostic" "$case_dir/stderr" || {
      printf '%s: wanted diagnostic "%s", got "%s"\n' "$mode" "$diagnostic" "$(cat "$case_dir/stderr")" >&2
      return 1
    }
    [ ! -f "$case_dir/connected" ] || return 1
  fi
  case "$mode" in
    invalid-subnet) [ ! -s "$case_dir/calls" ] || return 1 ;;
    existing*) ! grep -q '^network create ' "$case_dir/calls" || return 1 ;;
  esac
  printf 'PASS %s\n' "$mode"
}

# A stopped server is not among the network's containers, but it keeps its static address for when it starts again.
# The subshell keeps this Docker wrapper from replacing the one above.
# shellcheck disable=SC2317,SC2329
check_stopped_address() (
  d() {
    case "$1 $2" in
      'network inspect') printf '172.31.250.10/24 ' ;;
      'ps -aq') [[ "$*" != *"--filter network=$NETWORK" ]] || printf 'up-id\nstopped-id\n' ;;
      'ps -q') [[ "$*" != *"--filter network=$NETWORK" ]] || printf 'up-id\n' ;;
      'container inspect')
        local id
        for id in "${@:5}"; do
          case $id in
            up-id) printf '172.31.250.10\n' ;;
            # As in Docker, a stopped container has a configured address and no current one.
            stopped-id) if [[ $4 == *.IPAMConfig*.IPv4Address* ]]; then printf '172.31.250.11\n'; else printf '\n'; fi ;;
            *) return 1 ;;
          esac
        done
        ;;
      *) printf 'unexpected Docker call: %s\n' "$*" >&2; return 99 ;;
    esac
  }
  local ip
  ip=$(alloc_ip 172.31.250.12) || return 1
  [ "$ip" = 172.31.250.13 ] || { printf 'stopped-address: chose %s, want 172.31.250.13\n' "$ip" >&2; return 1; }
  printf 'PASS stopped-address\n'
)

failed=0
check_stopped_address || failed=1
for mode in fresh existing race-valid; do
  check_case "$mode" 172.31.251.0/24 0 || failed=1
done
for mode in existing-wrong race-driver race-label race-subnet; do
  check_case "$mode" 172.31.251.0/24 1 'is not our bridge with subnet' || failed=1
done
check_case race-missing 172.31.251.0/24 1 'cannot create network' || failed=1
check_case invalid-subnet 172.31.251.0/16 1 'FS_SUBNET2 must be a /24 subnet' || failed=1
exit "$failed"
