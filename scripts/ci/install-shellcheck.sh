#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl -fsSL -o "$work/shellcheck.tar.xz" \
  https://github.com/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.x86_64.tar.xz
# Asset digest from https://api.github.com/repos/koalaman/shellcheck/releases/tags/v0.12.0.
printf '%s  %s\n' 28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754 \
  "$work/shellcheck.tar.xz" | sha256sum -c -
tar xf "$work/shellcheck.tar.xz" -C "$work" shellcheck-v0.12.0/shellcheck
mkdir -p "$RUNNER_TEMP/shellcheck-bin"
install -m 0755 "$work/shellcheck-v0.12.0/shellcheck" "$RUNNER_TEMP/shellcheck-bin/shellcheck"
echo "$RUNNER_TEMP/shellcheck-bin" >> "$GITHUB_PATH"
"$RUNNER_TEMP/shellcheck-bin/shellcheck" --version
