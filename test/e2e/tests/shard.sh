#!/bin/bash
set -euo pipefail
DIR=$(cd "$(dirname "$0")/.." && pwd)
expected=$(mktemp)
actual=$(mktemp)
trap 'rm -f "$expected" "$actual"' EXIT
for file in "$DIR"/scenarios/*.sh; do basename "$file" .sh; done | LC_ALL=C sort > "$expected"
for count in {1..8}; do
  : > "$actual"
  for ((shard=1; shard<=count; shard++)); do
    bash "$DIR/shard.sh" "$shard" "$count" >> "$actual"
  done
  LC_ALL=C sort -o "$actual" "$actual"
  diff -u "$expected" "$actual"
done
LC_ALL=C sort "$DIR/smoke.txt" > "$expected"
for count in {1..8}; do
  : > "$actual"
  for ((shard=1; shard<=count; shard++)); do
    bash "$DIR/shard.sh" "$shard" "$count" smoke >> "$actual"
  done
  LC_ALL=C sort -o "$actual" "$actual"
  diff -u "$expected" "$actual"
done
fixture=$(mktemp -d)
trap 'rm -f "$expected" "$actual"; rm -rf "$fixture"' EXIT
mkdir "$fixture/scenarios"
cp "$DIR/shard.sh" "$fixture/shard.sh"
touch "$fixture/scenarios/"{a,b,c,d}.sh
printf 'a 100\nb 40\nc 10\n' > "$fixture/durations.txt"
test "$(bash "$fixture/shard.sh" 1 2)" = a
test "$(bash "$fixture/shard.sh" 2 2)" = "$(printf 'b\nc\nd')"
for invalid in '' $'a\na\n' $'unknown\n'; do
  printf '%s' "$invalid" > "$fixture/smoke.txt"
  if bash "$fixture/shard.sh" 1 2 smoke > "$actual" 2> "$fixture/error"; then
    echo 'shard.sh accepted an invalid smoke list' >&2
    exit 1
  fi
  if [ -s "$actual" ]; then
    echo 'shard.sh printed scenario names for an invalid smoke list' >&2
    exit 1
  fi
done

printf 'b\n' > "$fixture/smoke.txt"
# Named scenarios join the smoke list, one already in it counts once, and the shards balance them with the rest.
test "$(bash "$fixture/shard.sh" 1 2 smoke a b)" = a
test "$(bash "$fixture/shard.sh" 2 2 smoke a b)" = b
test "$(bash "$fixture/shard.sh" 1 1 smoke c c)" = "$(printf 'b\nc')"
refuse() {
  local status=$1 message=$2
  shift 2
  local actual_status=0
  bash "$fixture/shard.sh" "$@" > "$actual" 2> "$fixture/error" || actual_status=$?
  if [ "$actual_status" != "$status" ] || [ -s "$actual" ] || ! grep -Fq "$message" "$fixture/error"; then
    echo "shard.sh $*: expected status $status and '$message', got status $actual_status" >&2
    cat "$actual" "$fixture/error" >&2
    exit 1
  fi
}
refuse 1 'unknown scenario names: z' 1 2 smoke a z
refuse 2 'usage:' 1 2 full a

echo 'Every scenario appears in exactly one shard for counts 1 through 8.'
