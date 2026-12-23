#!/bin/bash
# preseal_ids lists only healthy containers; a paused update's candidates never match.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
export NETWORK=shop-stage

complete_listing() { "$@"; }

# shellcheck source=/dev/null
. "$root/test/e2e/migrate-preseal.sh"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export fixture=$tmp/fixture server_b=server-b FAKE=
inside() { bash "$fixture" exec "$@"; }
# The fake answers only these calls, so a format that reads more than the named fields fails.
cat >"$fixture" <<'STUB'
[ "$1 $2 $3" = 'exec server-b docker' ] || { printf 'unexpected fixture call: %s\n' "$*" >&2; exit 99; }
shift 3
[ "$FAKE" != down ] || { echo 'no such server' >&2; exit 1; }
service=shop-stage-web-main
state='{{.Name}} state={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}{{with .State.Health}} health={{.Status}}{{range .Log}}{{"\n"}}  check exit={{.ExitCode}} start={{.Start}} end={{.End}}{{end}}{{end}}'
case "$*" in
  "ps -q --no-trunc --filter label=com.docker.swarm.service.name=$service --filter health=healthy")
    printf '%s\n' cidhealthy2 cidhealthy1
    ;;
  "ps --no-trunc --filter label=com.docker.swarm.service.name=$service --format {{.ID}} {{.Status}}")
    printf '%s\n' 'cidhealthy1 Up 2 minutes (healthy)' 'cidstarting3 Up 3 seconds (health: starting)' 'cidhealthy2 Up 2 minutes (healthy)'
    ;;
  "service ps --no-trunc --format {{.ID}} desired={{.DesiredState}} current={{.CurrentState}} error={{.Error}} $service")
    [ "$FAKE" != hang ] || exec sleep 60
    echo 'task1 desired=Shutdown current=Failed 9 seconds ago error="task: non-zero exit (1)"'
    ;;
  "inspect --format $state cidhealthy1")
    printf '%s\n' '/web.1.task1 state=exited exit=137 oom=false health=unhealthy' '  check exit=-1 start=t1 end=t2'
    ;;
  "inspect --format $state cidhealthy2")
    echo '/web.2.task2 state=running exit=0 oom=false health=healthy'
    ;;
  "inspect --format $state cidgone9")
    echo 'Error: No such object: cidgone9' >&2
    exit 1
    ;;
  "service inspect --format {{json .UpdateStatus}} $service")
    echo '{"State":"paused","Message":"update paused"}'
    ;;
  *)
    printf 'unexpected docker call: %s\n' "$*" >&2
    exit 1
    ;;
esac
STUB

ids=$(preseal_ids) || {
  printf 'preseal_ids failed\n' >&2
  exit 1
}
want=$(printf '%s\n' 'cidhealthy1' 'cidhealthy2')
if [ "$ids" != "$want" ]; then
  printf 'healthy-only listing: want\n%s\ngot\n%s\n' "$want" "$ids" >&2
  exit 1
fi
echo 'healthy-only listing passed'

detail=$(preseal_mismatch_detail $'cidhealthy1\ncidhealthy2' $'cidhealthy1') || {
  printf 'preseal_mismatch_detail failed\n' >&2
  exit 1
}
case $detail in
  *'healthy before:'*$'\n''cidhealthy1'$'\n''cidhealthy2'*'healthy after:'*$'\n''cidhealthy1'*'running:'*'cidstarting3 Up 3 seconds (health: starting)'*) ;;
  *)
    printf 'mismatch detail missing before/after/running with health, got:\n%s\n' "$detail" >&2
    exit 1
    ;;
esac
echo 'mismatch detail passed'

# has LABEL TEXT...: every TEXT is in $detail.
has() {
  local label=$1 text
  shift
  for text in "$@"; do
    [[ $detail == *"$text"* ]] || {
      printf '%s: missing "%s" in:\n%s\n' "$label" "$text" "$detail" >&2
      exit 1
    }
  done
  printf '%s passed\n' "$label"
}
tasks='task1 desired=Shutdown current=Failed 9 seconds ago error="task: non-zero exit (1)"'
first=$'cidhealthy1: /web.1.task1 state=exited exit=137 oom=false health=unhealthy\n  check exit=-1 start=t1 end=t2'
second='cidhealthy2: /web.2.task2 state=running exit=0 oom=false health=healthy'
update='update status: {"State":"paused","Message":"update paused"}'

detail=$(preseal_mismatch_detail $'cidhealthy1\ncidhealthy2' '')
has 'task history, container states and update status' "$tasks" "$first" "$second" "$update"

detail=$(preseal_mismatch_detail $'cidgone9\ncidhealthy2' '')
has 'a removed container' 'cidgone9: (could not read: exit 1)' 'No such object: cidgone9' "$tasks" "$second" "$update"

detail=$(FAKE=hang D_TIMEOUT=1 preseal_mismatch_detail 'cidhealthy1' '')
has 'a read that hangs' 'service tasks:'$'\n''(could not read: exit 124)' "$first" "$update"

detail=$(FAKE=down preseal_mismatch_detail 'cidhealthy1' '') || {
  echo 'unreachable server: the diagnostic failed' >&2
  exit 1
}
has 'an unreachable server' '(could not list running containers)' 'service tasks:'$'\n''(could not read: exit 1)' \
  'cidhealthy1: (could not read: exit 1)' 'update status: (could not read: exit 1)'
