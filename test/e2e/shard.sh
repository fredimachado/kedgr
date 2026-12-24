#!/bin/bash
# Print the scenarios assigned to one duration-balanced shard, in run order.
# The smoke scope also takes scenario names to run with the smoke list.
set -euo pipefail
if [ "$#" -lt 2 ] || [[ ! $1 =~ ^[1-9][0-9]*$ || ! $2 =~ ^[1-9][0-9]*$ ]] || (( $1 > $2 )) || [[ ${3:-full} != full && ${3:-full} != smoke ]] || { [ "$#" -gt 3 ] && [ "$3" != smoke ]; }; then
  echo "usage: shard.sh SHARD COUNT [full|smoke [NAME...]] (1 <= SHARD <= COUNT)" >&2
  exit 2
fi
DIR=$(cd "$(dirname "$0")" && pwd)
python3 - "$DIR" "$1" "$2" "${3:-full}" "${@:4}" <<'PY'
from pathlib import Path
from statistics import median
import sys

directory = Path(sys.argv[1])
shard, count = map(int, sys.argv[2:4])
scope = sys.argv[4]
durations = {}
for line in (directory / "durations.txt").read_text(encoding="utf-8").splitlines():
    name, seconds = line.split()
    if name in durations or int(seconds) <= 0:
        raise ValueError(f"invalid duration for {name}")
    durations[name] = int(seconds)
default = median(durations.values())
scenarios = sorted(path.stem for path in (directory / "scenarios").glob("*.sh"))
if scope == "smoke":
    smoke = (directory / "smoke.txt").read_text(encoding="utf-8").splitlines()
    if not smoke or len(smoke) != len(set(smoke)) or not set(smoke) <= set(scenarios):
        raise ValueError("smoke list must contain distinct existing scenario names")
    added = set(sys.argv[5:])
    if not added <= set(scenarios):
        raise ValueError(f"unknown scenario names: {' '.join(sorted(added - set(scenarios)))}")
    scenarios = added.union(smoke)
loads = [0] * count
assignments = [[] for _ in range(count)]
for name in sorted(scenarios, key=lambda n: (-durations.get(n, default), n)):
    target = min(range(count), key=lambda i: (loads[i], i))
    assignments[target].append(name)
    loads[target] += durations.get(name, default)
print("\n".join(sorted(assignments[shard - 1])), end="\n" if assignments[shard - 1] else "")
PY
