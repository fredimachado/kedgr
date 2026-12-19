#!/bin/bash
set -euo pipefail
DIR=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export CALLS=$tmp/calls DOCKER_BIN=$tmp/docker
export E2E_PULL_RETRY_DELAY=0
cat > "$DOCKER_BIN" <<'DOCKER'
#!/bin/bash
printf '%s\n' "$*" >> "$CALLS"
if [ "$1" = pull ]; then
  count_file="${CALLS}.pull-count"
  n=0
  if [ -f "$count_file" ]; then
    n=$(cat "$count_file")
  fi
  n=$((n + 1))
  printf '%s\n' "$n" > "$count_file"
  if [ "${FAIL_PULLS:-0}" -ge "$n" ]; then
    echo 'registry error' >&2
    exit 1
  fi
fi
DOCKER
chmod +x "$DOCKER_BIN"
bash "$DIR/ci-images.sh" > "$tmp/output"
[ "$(grep -c '^pull mirror.gcr.io/library/.*@sha256:' "$CALLS")" -eq 6 ]
[ "$(grep '^pull ' "$CALLS" | sort -u | wc -l)" -eq 6 ]
[ "$(grep -c '^tag ' "$CALLS")" -eq 7 ]
for tag in nginx:alpine debian:12 registry:2 registry:2.8.3 postgres:17-alpine redis:7-alpine alpine:3.20; do
  grep -q "^tag mirror.gcr.io/library/.*@sha256:.* $tag$" "$CALLS"
done
grep -c '^pulled ' "$tmp/output" | grep -x >/dev/null 6

: > "$CALLS"
rm -f "$CALLS.pull-count"
FAIL_PULLS=1 bash "$DIR/ci-images.sh" > "$tmp/output"
[ "$(grep -c '^pull mirror.gcr.io/library/.*@sha256:' "$CALLS")" -eq 7 ]
[ "$(grep -c '^tag ' "$CALLS")" -eq 7 ]
[ "$(grep -c '^pulled ' "$tmp/output")" -eq 6 ]
for tag in nginx:alpine debian:12 registry:2 registry:2.8.3 postgres:17-alpine redis:7-alpine alpine:3.20; do
  grep -q "^tag mirror.gcr.io/library/.*@sha256:.* $tag$" "$CALLS"
done

: > "$CALLS"
rm -f "$CALLS.pull-count"
if FAIL_PULLS=99 bash "$DIR/ci-images.sh" > "$tmp/output" 2>&1; then
  echo 'Persistent failure succeeded' >&2; exit 1
fi
[ "$(grep -c '^pull ' "$CALLS")" -eq 3 ]
grep -q 'registry error' "$tmp/output"
tail -n 1 "$tmp/output" | grep >/dev/null '^e2e images unavailable from mirror.gcr.io: '
echo 'Mirror image preparation passed.'
