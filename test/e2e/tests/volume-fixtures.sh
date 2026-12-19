#!/bin/bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export E2E_ROOT=$tmp PROJECT=shop ENVN=stage
# shellcheck source=/dev/null
. "$root/test/e2e/lib.sh"

d() {
  if [ "$*" != "volume ls --format {{.Name}}" ]; then
    printf 'unexpected Docker call: %s\n' "$*" >&2
    return 1
  fi
  if [ "$fixture_reply" = large ]; then
    printf '%s\n' pgdata
    seq -f 'fixture-volume-%05g' 49999
    return
  fi
  printf '%s\n' pgdata2
  case $fixture_reply in
    exists) printf '%s\n' pgdata ;;
    failed) echo 'fake Docker could not list volumes' >&2; return 1 ;;
    warning) echo 'fake Docker returned a partial list' >&2 ;;
  esac
}

fixture_reply=free
if ! out=$(refuse_existing_volume pgdata 2>&1); then
  printf 'free pgdata was refused: %s\n' "$out" >&2
  exit 1
fi
echo 'free pgdata passed with pgdata2 present'

for fixture_reply in exists large; do
  if out=$(refuse_existing_volume pgdata 2>&1) || [ "$out" != 'fixture refuses existing unrecorded volume pgdata' ]; then
    printf 'expected exact-name refusal for pgdata in %s listing, got: %s\n' "$fixture_reply" "$out" >&2
    exit 1
  fi
  printf '%s listing: %s\n' "$fixture_reply" "$out"
done

for fixture_reply in failed warning; do
  if out=$(refuse_existing_volume pgdata 2>&1) || [[ $out != *'list Docker volumes'* || $out != *'fake Docker'* ]]; then
    printf 'expected Docker listing failure for %s, got: %s\n' "$fixture_reply" "$out" >&2
    exit 1
  fi
  printf '%s\n' "$out"
done

fixture=$tmp/test/e2e
mkdir -p "$fixture/scenarios" "$fixture/tests" "$tmp/.agent"
cp "$root/test/e2e/tests/scenarios.py" "$fixture/tests/"
cat >"$tmp/.agent/corrections.md" <<'CORRECTION'
## 2026-12-20: Fixture correction

- Rule: Keep fixture state isolated.
- Level: 2.
- Proven: This fixture runs the checker.
- Existing violations: None.
CORRECTION
touch "$fixture/tests/scenario-sleeps.tsv" "$fixture/tests/correction-shape.tsv"
echo '{}' >"$fixture/tests/scenario-overlays.json"
echo '01-planted-volume 1' >"$fixture/durations.txt"
scenario=$fixture/scenarios/01-planted-volume.sh
cat >"$scenario" <<'SH'
cat > "$MAN/compose.yml" <<YML
services:
  db:
    image: postgres
volumes:
  pgdata: {}
YML
SH
expect_unguarded_refusal() {
  local style=$1 out
  if out=$(python3 "$fixture/tests/scenarios.py" 2>&1) || [[ $out != *'01-planted-volume.sh'* || $out != *'refuse_existing_volume'* ]]; then
    printf 'expected the checker to refuse the %s Compose volume, got: %s\n' "$style" "$out" >&2
    exit 1
  fi
  printf '%s Compose volume: %s\n' "$style" "$out"
}

expect_unguarded_refusal flush-left
sed -i '2,/^YML$/{ /^YML$/!s/^/  /; }' "$scenario"
expect_unguarded_refusal indented
echo 'refuse_existing_volume shop-stage-db_pgdata || exit 1' >>"$scenario"
python3 "$fixture/tests/scenarios.py"

cat >"$scenario" <<'SH'
cat > "$MAN/compose.yml" <<YML
  services:
    db:
      image: postgres
      volumes:
        - ./data:/data
YML
SH
echo 'nested service volumes'
python3 "$fixture/tests/scenarios.py"
