#!/bin/bash
# preseal_ids lists only healthy containers; a paused update's candidates never match.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
export NETWORK=shop-stage

complete_listing() { "$@"; }

# shellcheck source=/dev/null
. "$root/test/e2e/migrate-preseal.sh"

preseal_docker() {
  case "$*" in
    'ps -q --no-trunc --filter label=com.docker.swarm.service.name=shop-stage-web-main --filter health=healthy')
      printf '%s\n' 'cidhealthy2' 'cidhealthy1'
      ;;
    'ps -q --no-trunc --filter label=com.docker.swarm.service.name=shop-stage-web-main')
      printf '%s\n' 'cidhealthy2' 'cidstarting3' 'cidhealthy1'
      ;;
    'ps --no-trunc --filter label=com.docker.swarm.service.name=shop-stage-web-main --format {{.ID}} {{.Status}}')
      printf '%s\n' 'cidhealthy1 Up 2 minutes (healthy)' 'cidstarting3 Up 3 seconds (health: starting)' 'cidhealthy2 Up 2 minutes (healthy)'
      ;;
    *)
      printf 'unexpected docker call: %s\n' "$*" >&2
      return 1
      ;;
  esac
}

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
