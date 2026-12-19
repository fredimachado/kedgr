#!/usr/bin/env bash
set -euo pipefail

# Retry downloads only; callers keep builds and tests outside this helper.
for attempt in 1 2 3; do
  echo "Download attempt $attempt/3: $*" >&2
  if "$@"; then
    exit 0
  else
    status=$?
  fi
  if [ "$attempt" -eq 3 ]; then
    exit "$status"
  fi
  sleep "$attempt"
done
