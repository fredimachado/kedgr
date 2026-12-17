#!/bin/bash
# Remember and remove project directories without changing contexts.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"

profiles=$(mktemp -d "$RUN/context-link.XXXXXX") || exit 1
checkout="$profiles/$PROJECT-checkout"
outside="$profiles/$ENVN-outside"
mkdir -p "$checkout/.kedgr" "$outside" || exit 1
for name in config work; do
  cp "$RUN/admin.json" "$profiles/$name.json" || exit 1
  cp "$profiles/$name.json" "$profiles/$name.original" || exit 1
done
base_manifest > "$checkout/.kedgr/kedgr.yml" || exit 1
export KEDGR_CONFIG="$profiles/config.json"
cd "$outside" || exit 1

out=$("$BIN" context link --manifest-dir "$checkout" 2>&1); code=$?
expect_code "link hidden manifest from outside" 0 "$code" "$out"
jq -e --arg p "$PROJECT" --arg d "$checkout/.kedgr" 'keys == [$p] and .[$p] == $d' "$profiles/config.links.json" >/dev/null || die "hidden link differs"
cp "$profiles/config.links.json" "$profiles/hidden.original" || exit 1
cd "$checkout" || exit 1
out=$("$BIN" context link 2>&1); code=$?
expect_code "repeat link" 0 "$code" "$out"
expect_contains "repeat diagnostic" "$out" "already linked"
cmp "$profiles/hidden.original" "$profiles/config.links.json" || die "repeat changed links"

base_manifest > "$checkout/kedgr.yml" || exit 1
out=$("$BIN" context link 2>&1); code=$?
expect_code "replacement requires consent" 1 "$code" "$out"
expect_contains "old directory" "$out" "$checkout/.kedgr"
expect_contains "proposed directory" "$out" "proposed directory: $checkout"
expect_contains "replacement guidance" "$out" "--replace"
cmp "$profiles/hidden.original" "$profiles/config.links.json" || die "refusal changed links"
out=$("$BIN" context link --replace 2>&1); code=$?
expect_code "replace hidden directory with root" 0 "$code" "$out"
jq -e --arg p "$PROJECT" --arg d "$checkout" 'keys == [$p] and .[$p] == $d' "$profiles/config.links.json" >/dev/null || die "root link differs"
cp "$profiles/config.links.json" "$profiles/root.original" || exit 1

printf 'project: [\n' > "$checkout/kedgr.yml" || exit 1
out=$("$BIN" context link --replace 2>&1); code=$?
expect_code "invalid root stops discovery" 1 "$code" "$out"
expect_contains "invalid root diagnostic" "$out" "did not find expected node content"
cmp "$profiles/root.original" "$profiles/config.links.json" || die "invalid source changed links"
rm "$checkout/kedgr.yml" "$checkout/.kedgr/kedgr.yml" || exit 1
out=$("$BIN" context link --replace 2>&1); code=$?
expect_code "both candidates missing" 1 "$code" "$out"
expect_contains "missing root" "$out" "$checkout/kedgr.yml"
expect_contains "missing hidden manifest" "$out" "$checkout/.kedgr/kedgr.yml"
cmp "$profiles/root.original" "$profiles/config.links.json" || die "missing source changed links"

base_manifest > "$checkout/.kedgr/kedgr.yml" || exit 1
out=$("$BIN" context link --config "$profiles/work.json" 2>&1); code=$?
expect_code "explicit second profile" 0 "$code" "$out"
jq -e --arg p "$PROJECT" --arg d "$checkout/.kedgr" 'keys == [$p] and .[$p] == $d' "$profiles/work.links.json" >/dev/null || die "second profile link differs"
cmp "$profiles/root.original" "$profiles/config.links.json" || die "second profile changed first"

out=$("$BIN" context unlink --project "$PROJECT" 2>&1); code=$?
expect_code "unlink" 0 "$code" "$out"
jq -e '. == {}' "$profiles/config.links.json" >/dev/null || die "unlink retained association"
out=$("$BIN" context unlink --project "$PROJECT" 2>&1); code=$?
expect_code "repeat unlink" 0 "$code" "$out"
expect_contains "repeat unlink diagnostic" "$out" "already unlinked"
out=$("$BIN" context current --project "$PROJECT" -e "$ENVN" 2>&1); code=$?
expect_code "context survives unlink" 0 "$code" "$out"
expect_contains "configured project survives" "$out" "project: $PROJECT"

for command in link unlink; do
  out=$("$BIN" context "$command" -- extra 2>&1); code=$?
  expect_code "$command refuses positional tail" 2 "$code" "$out"
  expect_contains "$command usage" "$out" "usage: kedgr context $command"
  out=$("$BIN" context "$command" -e "$ENVN" 2>&1); code=$?
  expect_code "$command refuses environment flag" 2 "$code" "$out"
done
out=$("$BIN" context link --manifest-dir '' 2>&1); code=$?
expect_code "empty directory refused" 2 "$code" "$out"
out=$("$BIN" context unlink --project 'bad name' 2>&1); code=$?
expect_code "invalid project refused" 2 "$code" "$out"
for name in config work; do
  cmp "$profiles/$name.original" "$profiles/$name.json" || die "context configuration changed"
done
finish
