#!/bin/bash
# expect_absent proves absence from a successful listing, not from a failed inspect.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export E2E_ROOT=$tmp PROJECT=shop ENVN=stage
# shellcheck source=/dev/null
. "$root/test/e2e/lib.sh"

d() {
  case "$*" in
    'service ls --format {{.Name}}')
      case $fixture_reply in
        present) printf '%s\n' 'web-main' 'web-main-extra' ;;
        prefix) printf '%s\n' 'web-main-extra' ;;
        failed) echo 'Cannot connect to the Docker daemon' >&2; return 1 ;;
        exit-empty) return 1 ;;
        warning) echo 'WARNING: partial listing' >&2; printf '%s\n' 'web-other' ;;
        *) printf '%s\n' 'web-other' ;;
      esac
      ;;
    'image ls --digests --no-trunc --format {{.Repository}}@{{.Digest}}')
      case $fixture_reply in
        image-other) printf '%s\n' 'other.example/web@sha256:abc' ;;
        image-named) printf '%s\n' 'reg.example/web@sha256:abc' 'other.example/web@sha256:abc' ;;
        *) printf 'unexpected image fixture_reply: %s\n' "$fixture_reply" >&2; return 1 ;;
      esac
      ;;
    *)
      printf 'unexpected Docker call: %s\n' "$*" >&2
      return 1
      ;;
  esac
}

fixture_reply=absent
if ! out=$(expect_absent 'web-main is absent' service web-main 2>&1) || [[ $out != *'ok   web-main is absent'* ]]; then
  printf 'absent should pass, got: %s\n' "$out" >&2
  exit 1
fi
echo 'absent passed'

fixture_reply=present
if out=$(expect_absent 'web-main is absent' service web-main 2>&1) || [[ $out != *'FAIL web-main is absent'* || $out != *'web-main exists'* ]]; then
  printf 'present should fail naming the object, got: %s\n' "$out" >&2
  exit 1
fi
echo 'present failed as expected'

fixture_reply=prefix
if ! out=$(expect_absent 'web-main is absent' service web-main 2>&1) || [[ $out != *'ok   web-main is absent'* ]]; then
  printf 'prefix-only longer name should pass, got: %s\n' "$out" >&2
  exit 1
fi
echo 'prefix-only longer name passed'

fixture_reply=failed
if out=$(expect_absent 'web-main is absent' service web-main 2>&1) || [[ $out != *'FAIL web-main is absent'* || $out != *'Cannot connect to the Docker daemon'* ]]; then
  printf 'failing d should fail and show its error, got: %s\n' "$out" >&2
  exit 1
fi
echo 'failing d failed with its error'

fixture_reply=exit-empty
if out=$(expect_absent 'web-main is absent' service web-main 2>&1) || [[ $out != *'FAIL web-main is absent'* ]]; then
  printf 'exit 1 with empty stderr should fail, got: %s\n' "$out" >&2
  exit 1
fi
echo 'exit 1 with empty stderr failed as expected'

fixture_reply=warning
if out=$(expect_absent 'web-main is absent' service web-main 2>&1) || [[ $out != *'FAIL web-main is absent'* || $out != *'WARNING: partial listing'* ]]; then
  printf 'exit 0 with stderr warning should fail, got: %s\n' "$out" >&2
  exit 1
fi
echo 'exit 0 with stderr warning failed as expected'

saved_root=$E2E_ROOT
E2E_ROOT=$tmp/missing-e2e-root
if out=$(expect_absent 'web-main is absent' service web-main 2>&1) || [[ $out != *'FAIL web-main is absent'* || $out != *'cannot create a temp file for the listing'* ]]; then
  E2E_ROOT=$saved_root
  printf 'missing E2E_ROOT should fail mktemp via fail, got: %s\n' "$out" >&2
  exit 1
fi
E2E_ROOT=$saved_root
echo 'missing E2E_ROOT failed mktemp as expected'

fixture_reply=image-other
if ! out=$(expect_absent 'named image is absent' image 'reg.example/web@sha256:abc' 2>&1) || [[ $out != *'ok   named image is absent'* ]]; then
  printf 'same digest under another repository should pass, got: %s\n' "$out" >&2
  exit 1
fi
echo 'same digest under another repository passed'

fixture_reply=image-named
if out=$(expect_absent 'named image is absent' image 'reg.example/web@sha256:abc' 2>&1) || [[ $out != *'FAIL named image is absent'* || $out != *'reg.example/web@sha256:abc exists'* ]]; then
  printf 'named repository@digest should fail when present, got: %s\n' "$out" >&2
  exit 1
fi
echo 'named repository@digest failed as expected when present'
