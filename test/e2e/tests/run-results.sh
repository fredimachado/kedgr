#!/bin/bash
# run.sh writes one true line per planned scenario to runs/results.jsonl, however the run ends.
# The stubs expand their variables when they run.
# shellcheck disable=SC2016
set -euo pipefail
dir=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME=$tmp/home DOCKER_BIN=$tmp/docker CLOCK=$tmp/clock
mkdir -p "$HOME" "$tmp/scenarios"
cp "$dir/run.sh" "$dir/lib.sh" "$tmp/"

# run.sh reads the time from this clock, which only the stubs advance.
date() { cat "$CLOCK"; }
advance() { echo $(($(cat "$CLOCK") + $1)) >"$CLOCK"; }
export -f date advance

cat >"$tmp/setup.sh" <<'STUB'
mkdir -p "$E2E_ROOT/logs"
advance 30
[ ! -f "$E2E_ROOT/break-setup" ]
STUB
: >"$tmp/stop.sh"
printf 'exit 1\n' >"$tmp/build.sh"
printf 'advance 11\n' >"$tmp/scenarios/01-pass.sh"
printf 'advance 2; : >"$E2E_ROOT/break-setup"; exit 1\n' >"$tmp/scenarios/02-fail.sh"
: >"$tmp/scenarios/03-unready.sh"
# Kills the run.sh that started it, and nothing else.
printf 'kill -KILL "$PPID"\n' >"$tmp/scenarios/04-kill.sh"

cat >"$DOCKER_BIN" <<'STUB'
#!/bin/bash
shift 2 # --host and its value
if [ "$1" = info ] && [ -f "$E2E_ROOT/docker-gone" ]; then exit 1; fi
STUB
chmod +x "$DOCKER_BIN"
printf 'advance 5; : >"$E2E_ROOT/docker-gone"\n' >"$tmp/scenarios/05-stops-docker.sh"

# check CASE STATUS 'NAME OUTCOME [SECONDS]'... -- RUN_ARGS: run.sh exits with STATUS and records exactly these lines.
check() {
  local case=$1 status=$2 rc=0 name outcome seconds want=
  shift 2
  while [ "$1" != -- ]; do
    read -r name outcome seconds <<<"$1"
    want+="{\"scenario\":\"$name\",\"outcome\":\"$outcome\"${seconds:+,\"seconds\":$seconds}}"$'\n'
    shift
  done
  shift
  export E2E_ROOT=$tmp/$case
  mkdir -p "$E2E_ROOT/runs"
  echo 'a line of an earlier run' >"$E2E_ROOT/runs/results.jsonl"
  echo 1000 >"$CLOCK"
  output=$(bash "$tmp/run.sh" "$@" 2>&1) || rc=$?
  if [ "$rc" -ne "$status" ]; then
    printf '%s: exit %s, want %s\n%s\n' "$case" "$rc" "$status" "$output" >&2
    exit 1
  fi
  if ! diff <(printf '%s' "$want") "$E2E_ROOT/runs/results.jsonl" >&2; then
    printf '%s: results differ\n%s\n' "$case" "$output" >&2
    exit 1
  fi
  printf 'PASS %s\n' "$case"
}

check outcomes 1 '01-pass pass 41' '02-fail fail 32' '03-unready setup_failed 30' -- \
  --no-build 01-pass 02-fail 03-unready
want='summary
  PASS  01-pass
  FAIL  02-fail
  FAIL  03-unready
2 scenario(s) failed'
if [ "summary${output##*summary}" != "$want" ]; then
  printf 'the printed summary changed:\n%s\n' "$output" >&2
  exit 1
fi

check docker-gone 1 '05-stops-docker pass 35' '01-pass not_run' '02-fail not_run' -- \
  --no-build 05-stops-docker 01-pass 02-fail
check killed 137 '01-pass pass 41' '04-kill not_run' '02-fail not_run' -- \
  --no-build 01-pass 04-kill 02-fail
check build-failed 1 '01-pass not_run' '02-fail not_run' -- 01-pass 02-fail
