#!/bin/bash
# Browse configured and hosted contexts by their complete agent URL.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
started=$SECONDS
die() { fail "context tree fixture" "$1"; finish; }

SECOND=$PROJECT-two
THIRD=$PROJECT-three
NOCRED=$PROJECT-nocred
for project in "$SECOND" "$THIRD"; do
  add_environment "$project" "$ENVN" || die "could not add hosted environment"
done
profiles=$(mktemp -d "$RUN/context-tree.XXXXXX") || exit 1
profile=$profiles/tree.json
offline=$profiles/offline.json
outside=$profiles/outside
mkdir -p "$outside" || exit 1
jq -e --arg p "$THIRD" 'del(.projects[$p])' "$RUN/admin.json" > "$profile" || die "could not omit third context"
for project in "$PROJECT" "$SECOND"; do
  variable=$(jq -er --arg p "$project" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$profile") || die "missing token variable"
  "$BIN" context add --project "$project" -e "$ENVN" --url "http://$AGENT_LISTEN" --token-env "$variable" --host "$PROJECT-rack" --config "$profile" >/dev/null || die "could not label context"
done
"$BIN" context link --manifest-dir "$MAN" --config "$profile" > "$LOG/tree-link.txt" || die "could not link checkout"
jq -e --arg p "$PROJECT" --arg d "$MAN" '.[$p] == $d' "$profiles/tree.links.json" >/dev/null || die "linked directory differs"
cd "$outside" || exit 1

out=$("$BIN" context list --tree --config "$profile" 2>&1); code=$?
expect_code "offline tree outside checkout" 0 "$code" "$out"
expect_eq "one complete agent heading" 1 "$(grep -Fc "http://$AGENT_LISTEN [$PROJECT-rack]" <<< "$out")"
expect_contains "first project has linked checkout" "$out" "$PROJECT/$ENVN  $MAN"
expect_contains "second project is unlinked" "$out" "$SECOND/$ENVN  unlinked"
expect_not_contains "offline tree omits hosted-only pair" "$out" "$THIRD/$ENVN"

out=$("$BIN" context list --tree --check --config "$profile" 2>&1); code=$?
expect_code "checked tree answers" 0 "$code" "$out"
for project in "$PROJECT" "$SECOND"; do
  row=$(grep -F "$project/$ENVN " <<< "$out") || die "configured row missing"
  expect_contains "configured $project answers" "$row" "answers"
done
expect_eq "hosted-only pair appears once" 1 "$(grep -Fc "$THIRD/$ENVN " <<< "$out")"
expect_contains "hosted-only pair is unconfigured" "$out" "$THIRD/$ENVN  unlinked  unconfigured"

missing=$(env_var "$NOCRED" "$ENVN")
unset "$missing"
"$BIN" context add --project "$NOCRED" -e "$ENVN" --url "http://$AGENT_LISTEN" --token-env "$missing" --config "$profile" >/dev/null 2>&1 || die "could not add missing-credential context"
out=$("$BIN" context list --tree --check --config "$profile" 2>&1); code=$?
expect_code "checked tree reports missing credential" 1 "$code" "$out"
row=$(grep -F "$NOCRED/$ENVN " <<< "$out") || die "missing-credential row absent"
expect_contains "missing credential diagnostic" "$row" "no token"
for project in "$PROJECT" "$SECOND"; do
  row=$(grep -F "$project/$ENVN " <<< "$out") || die "configured row missing"
  expect_contains "other $project still answers" "$row" "answers"
done

# The recorder uses a dummy token and a separate profile.
export KEDGR_TREE_RECORDER_TOKEN=tree-recorder-dummy
export KEDGR_TREE_RECORDER_SECOND_TOKEN=tree-recorder-second-dummy
"$BIN" context add --project "$PROJECT" -e "$ENVN" --url "http://$HOOK_LISTEN/one" --token-env KEDGR_TREE_RECORDER_TOKEN --host "$PROJECT-rack" --config "$offline" >/dev/null || die "could not add first recorder context"
"$BIN" context add --project "$SECOND" -e "$ENVN" --url "http://$HOOK_LISTEN/two" --token-env KEDGR_TREE_RECORDER_SECOND_TOKEN --host "$PROJECT-rack" --config "$offline" >/dev/null || die "could not add second recorder context"
hook_reset || die "could not reset recorder"
requests=$(hook_requests) || die "could not read recorder"
jq -e 'type == "array" and length == 0' <<< "$requests" >/dev/null || die "recorder is not empty"
out=$("$BIN" ps --project "$PROJECT" -e "$ENVN" --config "$offline" 2>&1); code=$?
expect_code "recorder positive control" 1 "$code" "$out"
expect_contains "recorder returns HTTP 204" "$out" "HTTP 204"
requests=$(hook_requests) || die "could not read control request"
jq -e --arg path "/one/v1/projects/$PROJECT/environments/$ENVN/apps" 'type == "array" and length == 1 and .[0].method == "GET" and .[0].path == $path' <<< "$requests" >/dev/null || die "wrong control request"
hook_reset || die "could not reset recorder"
requests=$(hook_requests) || die "could not read reset recorder"
jq -e 'type == "array" and length == 0' <<< "$requests" >/dev/null || die "recorder reset failed"
out=$("$BIN" context list --tree --config "$offline" 2>&1); code=$?
expect_code "offline prefixed tree" 0 "$code" "$out"
for prefix in one two; do
  expect_eq "separate $prefix heading with equal label" 1 "$(grep -Fc "http://$HOOK_LISTEN/$prefix [$PROJECT-rack]" <<< "$out")"
done
requests=$(hook_requests) || die "could not read offline request listing"
jq -e 'type == "array" and length == 0' <<< "$requests" >/dev/null || die "offline tree sent a request"
pass "offline tree sent zero requests after recorder control"

"$BIN" context remove --project "$PROJECT" -e "$ENVN" --config "$profile" >/dev/null || die "could not remove first context"
out=$("$BIN" context list --tree --config "$profile" 2>&1); code=$?
expect_code "orphaned tree" 0 "$code" "$out"
expect_contains "orphan section" "$out" "Orphaned links"
expect_contains "orphan keeps linked directory" "$out" "  $PROJECT  $MAN"
"$BIN" context unlink --project "$PROJECT" --config "$profile" >/dev/null || die "could not unlink orphan"
out=$("$BIN" context list --tree --config "$profile" 2>&1); code=$?
expect_code "tree after unlink" 0 "$code" "$out"
expect_not_contains "orphan section removed" "$out" "Orphaned links"

before=$("$BIN" context list --config "$profile" 2> "$LOG/tree-flat-before.stderr"); code=$?
expect_code "flat baseline" 0 "$code" "$before"
printf '{' > "$profiles/tree.links.json" || exit 1
out=$("$BIN" context list --tree --config "$profile" 2>&1); code=$?
expect_code "tree refuses corrupt links" 1 "$code" "$out"
expect_contains "corrupt links diagnostic" "$out" "invalid project links"
after=$("$BIN" context list --config "$profile" 2> "$LOG/tree-flat-after.stderr"); code=$?
expect_code "flat ignores corrupt links" 0 "$code" "$after"
expect_eq "flat output unchanged" "$before" "$after"
out=$("$BIN" context list --tree --json --config "$profile" 2>&1); code=$?
expect_code "tree refuses JSON" 2 "$code" "$out"
expect_contains "tree JSON diagnostic" "$out" "--tree cannot be combined with --json"
printf 'context-tree measured duration: %s seconds\n' "$((SECONDS-started))"
finish
