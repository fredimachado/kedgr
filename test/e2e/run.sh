#!/bin/bash
# run.sh is the entry point of the Kedgr e2e harness.
#
#   run.sh [--no-build] [--keep] [scenario ...]
#
# It builds the binaries (unless --no-build). Then, for each scenario (default: every scenarios/*.sh in name order), it
# builds a fresh fixture with setup.sh and runs the scenario, so scenarios are independent. A name such as 00-smoke, or the
# file name 00-smoke.sh, selects scenarios/00-smoke.sh. Afterwards it stops the fixture with stop.sh unless --keep is
# given, prints a summary, and exits 1 when any scenario fails or Docker stops answering.
#
# The logs of each scenario are kept under $E2E_ROOT/runs/<scenario>, because setup clears $E2E_ROOT/logs for the next one.
#
# $E2E_ROOT/runs/results.jsonl holds one line per planned scenario, which CI uploads and history.py reads: scenario, outcome
# (pass, fail, setup_failed or not_run) and, unless not_run, the seconds of setup and scenario.
set -uo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
. "$DIR/lib.sh"

usage() {
  echo "usage: run.sh [--no-build] [--keep] [scenario ...]" >&2
  exit 2
}

build=1
keep=0
names=()
for arg in "$@"; do
  case $arg in
    --no-build) build=0 ;;
    --keep) keep=1 ;;
    -h | --help) usage ;;
    -*) usage ;;
    *) names+=("$(basename "$arg" .sh)") ;;
  esac
done

if [ ${#names[@]} -eq 0 ]; then
  for file in "$DIR"/scenarios/*.sh; do
    [ -f "$file" ] && names+=("$(basename "$file" .sh)")
  done
fi
if [ ${#names[@]} -eq 0 ]; then
  echo "no scenarios in $DIR/scenarios" >&2
  exit 2
fi
for name in "${names[@]}"; do
  if [ ! -f "$DIR/scenarios/$name.sh" ]; then
    echo "no scenario named $name in $DIR/scenarios" >&2
    exit 2
  fi
done

for file in "$DIR"/scenarios/*.sh; do
  if grep -Eq '\$BIN"?[[:space:]]+setup([[:space:]]|$)' "$file" && ! grep -Fxq 'export HOME="$FS_HOME"' "$file"; then
    echo "setup scenario lacks isolated HOME: $file" >&2
    exit 2
  fi
done

outcomes=()
seconds=()
for name in "${names[@]}"; do
  outcomes+=(not_run)
done

# The file is replaced whole, so a run that is cancelled or killed leaves true lines.
write_results() {
  local index line file=$E2E_ROOT/runs/results.jsonl
  mkdir -p "$E2E_ROOT/runs"
  for index in "${!names[@]}"; do
    line="{\"scenario\":\"${names[index]}\",\"outcome\":\"${outcomes[index]}\""
    [ -z "${seconds[index]-}" ] || line+=",\"seconds\":${seconds[index]}"
    printf '%s}\n' "$line"
  done >"$file.tmp" && mv -f "$file.tmp" "$file"
}
write_results

if [ "$build" -eq 1 ]; then
  if ! bash "$DIR/build.sh"; then
    echo "build failed; no scenario ran" >&2
    exit 1
  fi
fi

results=()
failed=0
docker_stopped=0
for index in "${!names[@]}"; do
  name=${names[index]}
  info_rc=0
  info=$(D_TIMEOUT=30 d info 2>&1) || info_rc=$?
  swarm_rc=0
  if [ "$info_rc" -eq 0 ]; then
    swarm=$(D_TIMEOUT=30 d node ls 2>&1) || swarm_rc=$?
  fi
  if [ "$info_rc" -ne 0 ] || [ "$swarm_rc" -ne 0 ]; then
    docker_status=Docker
    if [ "$swarm_rc" -ne 0 ]; then
      docker_status='Docker Swarm'
    fi
    if [ "$index" -eq 0 ]; then
      echo "$docker_status stopped answering before $name; the remaining scenarios did not run"
    else
      echo "$docker_status stopped answering after ${names[index-1]}; the remaining scenarios did not run"
    fi
    mkdir -p "$E2E_ROOT/runs"
    {
      printf 'docker info exited %s\n%s\n' "$info_rc" "$info"
      if [ "$swarm_rc" -ne 0 ]; then
        printf 'docker node ls exited %s\n%s\n' "$swarm_rc" "$swarm"
      fi
    } >"$E2E_ROOT/runs/docker-probe.log"
    docker_stopped=1
    for skipped in "${names[@]:index}"; do
      results+=("NOT RUN  $skipped")
    done
    break
  fi
  echo "== $name"
  # Timed from here to the end of the log copy, as durations.txt counts a scenario.
  started=$(date +%s)
  if bash "$DIR/setup.sh"; then
    bash "$DIR/scenarios/$name.sh"
    rc=$?
    outcome=fail
  else
    echo "  setup failed; the scenario did not run"
    rc=1
    outcome=setup_failed
  fi
  rm -rf "$E2E_ROOT/runs/$name"
  mkdir -p "$E2E_ROOT/runs/$name"
  cp -a "$LOG/." "$E2E_ROOT/runs/$name/" 2>/dev/null
  if [ "$rc" -eq 0 ]; then
    results+=("PASS  $name")
    outcome=pass
  else
    results+=("FAIL  $name")
    failed=$((failed + 1))
  fi
  outcomes[index]=$outcome
  seconds[index]=$(($(date +%s) - started))
  write_results
  echo
done

if [ "$keep" -eq 1 ]; then
  echo "--keep: the fixture is still running; stop it with stop.sh"
elif [ "$docker_stopped" -eq 1 ]; then
  timeout --kill-after=1s 30s bash "$DIR/stop.sh" || echo "stop.sh reported a problem" >&2
else
  bash "$DIR/stop.sh" || echo "stop.sh reported a problem" >&2
fi

echo "summary"
for line in "${results[@]}"; do
  echo "  $line"
done

if [ "$failed" -gt 0 ]; then
  echo "$failed scenario(s) failed"
  exit 1
fi
exit "$docker_stopped"
