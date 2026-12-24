#!/bin/bash
set -euo pipefail
DIR=$(cd "$(dirname "$0")/.." && pwd)
check() {
  local expected=$1 input=$2 actual
  actual=$(printf '%s\n' "$input" | bash "$DIR/changes.sh")
  if [ "$actual" != "$expected" ]; then
    printf 'for %s: expected %s, got %s\n' "$input" "$expected" "$actual" >&2
    exit 1
  fi
}
check 'go=false e2e=false harness=false actions=false' README.md
check 'go=true e2e=false harness=false actions=false' docs/user-guide.md
check 'go=true e2e=true harness=false actions=false' internal/x.go
check 'go=false e2e=true harness=true actions=false' test/e2e/scenarios/x.sh
check 'go=true e2e=true harness=true actions=true' .github/workflows/ci.yml
check 'go=true e2e=true harness=true actions=true' unknown.txt
check 'go=true e2e=true harness=false actions=false' examples/todo/kedgr.yml
check 'go=true e2e=true harness=false actions=false' deploy/systemd/kedgr.service
check 'go=true e2e=true harness=true actions=false' test/example/testdata/sample.txt
check 'go=true e2e=false harness=true actions=false' $'README.md\ndocs/spec-v1.md\ntest/phase1/a.sh'
check 'go=true e2e=false harness=true actions=false' scripts/vault/kedgr-vault.sh
check 'go=true e2e=false harness=true actions=false' scripts/vault/kedgr-vault.ps1
check 'go=true e2e=true harness=true actions=false' scripts/ci/retry-download.sh
check 'go=false e2e=false harness=true actions=true' scripts/ci/install-shellcheck.sh

# Run the workflow's diff command on a real rename across classifier groups.
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
git -C "$repo" init -q
git -C "$repo" config user.name 'CI test'
git -C "$repo" config user.email 'ci-test@example.invalid'
git -C "$repo" config diff.renames true
mkdir "$repo/docs"
printf 'guide content\n' > "$repo/docs/user-guide.md"
git -C "$repo" add .
git -C "$repo" -c core.hooksPath=/dev/null commit -qm base
base=$(git -C "$repo" rev-parse HEAD)
git -C "$repo" mv docs/user-guide.md docs/guide.md
git -C "$repo" -c core.hooksPath=/dev/null commit -qm rename
head=$(git -C "$repo" rev-parse HEAD)
# shellcheck disable=SC2016 # Match the literal variable reference in the workflow.
diff_command=$(tr -d '\r' < "$DIR/../../.github/workflows/ci.yml" | sed -n 's/^[[:space:]]*\(git diff .*\) > "\$RUNNER_TEMP\/changed-files"$/\1/p')
[ -n "$diff_command" ] || { echo 'Workflow diff command not found' >&2; exit 1; }
paths=$(cd "$repo" && BASE=$base HEAD=$head bash -c "$diff_command")
check 'go=true e2e=false harness=false actions=false' "$paths"

# A pull request also runs the scenarios it adds or changes.
fixture=$(mktemp -d)
trap 'rm -rf "$repo" "$fixture"' EXIT
mkdir "$fixture/scenarios"
cp "$DIR/changed-scenarios.sh" "$fixture/changed-scenarios.sh"
touch "$fixture/scenarios/"{1-a,2b-b,3-c,4-d,5-e,6-f,7-g}.sh
changed() { printf 'test/e2e/scenarios/%s.sh\n' "$@"; }
selects() {
  local scope=$1 paths=$2 expected actual
  expected=$(printf 'scope=%s\nscenarios=%s' "$3" "$4")
  actual=$(printf '%s\n' "$paths" | bash "$fixture/changed-scenarios.sh" "$scope")
  if [ "$actual" != "$expected" ]; then
    printf 'for %s scope and %s: expected %s, got %s\n' "$scope" "$paths" "$expected" "$actual" >&2
    exit 1
  fi
}
selects smoke $'README.md\ntest/e2e/lib.sh\ntest/e2e/scenarios/48-progress.py' smoke ''
selects smoke '' smoke ''
selects smoke "$(printf 'internal/x.go\n'; changed 2b-b)" smoke 2b-b
# 9-gone has no file, as a deleted or renamed scenario does not, and does not count towards the six.
selects smoke "$(changed 9-gone)" smoke ''
selects smoke "$(changed 1-a 2b-b 3-c 4-d 5-e 6-f 9-gone)" smoke '1-a 2b-b 3-c 4-d 5-e 6-f'
selects smoke "$(changed 1-a 2b-b 3-c 4-d 5-e 6-f 7-g)" full ''
selects full "$(changed 1-a)" full ''

# Names come from the pull request and reach a shell, so any other shape fails the job.
refuses() {
  if actual=$(printf '%s\n' "$1" | bash "$fixture/changed-scenarios.sh" smoke 2> "$fixture/error") ||
    [ -n "$actual" ] || ! grep -Fq 'invalid scenario name' "$fixture/error"; then
    printf 'for %s: expected a refusal, got %s\n' "$1" "$actual" >&2
    cat "$fixture/error" >&2
    exit 1
  fi
}
# shellcheck disable=SC2016 # The names are literal text.
for name in 1-A a-b 1_a '1-a b' '1-a;id' '1-$(id)'; do
  touch "$fixture/scenarios/$name.sh"
  refuses "$(changed 2b-b "$name")"
done
# git quotes a path that holds unusual bytes.
refuses '"test/e2e/scenarios/1-\303\251.sh"'

# The name rule accepts every scenario in the repository.
for file in "$DIR"/scenarios/*.sh; do basename "$file" .sh; done > "$fixture/names"
mapfile -t names < "$fixture/names"
all=$(changed "${names[@]}" | bash "$DIR/changed-scenarios.sh" smoke)
[ "$all" = $'scope=full\nscenarios=' ] || { echo "Unexpected selection for every scenario: $all" >&2; exit 1; }

echo 'Change classification passed.'
