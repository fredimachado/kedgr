#!/bin/bash
# Read a pull request's changed paths from standard input and print the e2e job's scope and, for the smoke scope, the
# changed scenarios to run with the smoke list, as GitHub step outputs.
#
#   changed-scenarios.sh full|smoke < paths
set -euo pipefail
export LC_ALL=C
DIR=$(cd "$(dirname "$0")" && pwd)
scope=$1
names=()
while IFS= read -r path; do
  case "$path" in
    # git quotes a path that holds unusual bytes, and no scenario name needs quoting.
    test/e2e/scenarios/*.sh | '"test/e2e/scenarios/'*'.sh"') ;;
    *) continue ;;
  esac
  # A deleted or renamed scenario is in the diff but has no file to run.
  [[ $path == '"'* || -f $DIR/${path#test/e2e/} ]] || continue
  name=${path#test/e2e/scenarios/}
  name=${name%.sh}
  if [[ ! $name =~ ^[0-9]+[a-z]*-[a-z0-9-]+$ ]]; then
    printf 'invalid scenario name: %q\n' "$path" >&2
    exit 1
  fi
  names+=("$name")
done
# More than six would not leave room in the two smoke shards' time limit.
if [ "${#names[@]}" -gt 6 ]; then
  scope=full
fi
[ "$scope" = smoke ] || names=()
printf 'scope=%s\nscenarios=%s\n' "$scope" "${names[*]}"
