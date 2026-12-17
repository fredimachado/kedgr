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

cd "$outside" || exit 1
export KEDGR_ENV='invalid/name'
context_url=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url' "$profiles/config.json") || die "read context URL"
out=$("$BIN" context current --context "$PROJECT/$ENVN" --json 2>&1); code=$?
expect_code "explicit context outside checkout" 0 "$code" "$out"
printf '%s' "$out" | jq -e --arg p "$PROJECT" --arg e "$ENVN" --arg u "$context_url" --arg c "$profiles/config.json" '
  .project == {value:$p, from:"--context"} and
  .environment == {value:$e, from:"--context"} and
  .url == {value:$u, from:("projects."+$p+".environments."+$e+".url")} and
  .config == {value:$c, from:"KEDGR_CONFIG"}' >/dev/null || die "explicit context sources differ"
out=$("$BIN" context current --context "$PROJECT/$ENVN" 2>&1); code=$?
expect_code "explicit context text" 0 "$code" "$out"
expect_contains "explicit project source" "$out" "project: $PROJECT (--context)"
expect_contains "explicit environment source" "$out" "environment: $ENVN (--context)"
expect_contains "explicit context URL" "$out" "url: $context_url"
expect_contains "explicit profile source" "$out" "config: $profiles/config.json (KEDGR_CONFIG)"
printf 'broken\n' > "$profiles/config.links.json" || exit 1
out=$("$BIN" context current --context "$PROJECT/$ENVN" --json 2>&1); code=$?
expect_code "inspection ignores broken links" 0 "$code" "$out"
printf '%s' "$out" | jq -e --arg p "$PROJECT" --arg e "$ENVN" '.project.value == $p and .environment.value == $e' >/dev/null || die "broken links changed selection"

# A failed read proves that this profile reaches the recorder before inspection proves absence.
recorder="$profiles/recorder.json"
export KEDGR_CONTEXT_RECORDER_TOKEN='context-recorder-dummy'
jq -n --arg p "$PROJECT" --arg e "$ENVN" --arg u "http://$HOOK_LISTEN" '{projects:{($p):{environments:{($e):{url:$u,token_env:"KEDGR_CONTEXT_RECORDER_TOKEN"}}}}}' > "$recorder" || exit 1
hook_reset || die "reset context recorder"
recorded=$(hook_requests) || die "list context recorder"
printf '%s' "$recorded" | jq -e 'type == "array" and length == 0' >/dev/null || die "recorder not initially empty"
out=$("$BIN" ps --project "$PROJECT" -e "$ENVN" --config "$recorder" 2>&1); code=$?
expect_code "recorder read control" 1 "$code" "$out"
expect_contains "recorder HTTP refusal" "$out" "agent returned HTTP 204"
recorded=$(hook_requests) || die "list recorded read"
printf '%s' "$recorded" | jq -e --arg path "/v1/projects/$PROJECT/environments/$ENVN/apps" 'length == 1 and .[0].method == "GET" and .[0].path == $path' >/dev/null || die "read control request differs"
hook_reset || die "reset read control"
recorded=$(hook_requests) || die "list reset recorder"
printf '%s' "$recorded" | jq -e 'type == "array" and length == 0' >/dev/null || die "recorder reset failed"
out=$("$BIN" context current --context "$PROJECT/$ENVN" --config "$recorder" --json 2>&1); code=$?
expect_code "inspection makes no request" 0 "$code" "$out"
printf '%s' "$out" | jq -e --arg u "http://$HOOK_LISTEN" --arg c "$recorder" '.url.value == $u and .config == {value:$c,from:"--config"}' >/dev/null || die "recorder inspection differs"
recorded=$(hook_requests) || die "list after offline inspection"
printf '%s' "$recorded" | jq -e 'type == "array" and length == 0' >/dev/null || die "inspection sent a request"

for selector in environment project duplicate invalid extra-slash empty directory tail; do
  case "$selector" in
    environment) args=(--context "$PROJECT/$ENVN" -e "$ENVN");;
    project) args=(--project "$PROJECT" --context "$PROJECT/$ENVN");;
    duplicate) args=(--context "$PROJECT/$ENVN" --context "$PROJECT/$ENVN");;
    invalid) args=(--context "$PROJECT");;
    extra-slash) args=(--context "$PROJECT/$ENVN/extra");;
    empty) args=(--context '');;
    directory) args=(--context "$PROJECT/$ENVN" --manifest-dir "$checkout");;
    tail) args=(--context "$PROJECT/$ENVN" -- extra);;
  esac
  out=$("$BIN" context current --config "$recorder" "${args[@]}" 2>&1); code=$?
  expect_code "context refuses $selector" 2 "$code" "$out"
  expect_contains "context $selector usage" "$out" "usage: kedgr context current"
done
recorded=$(hook_requests) || die "list after context usage errors"
printf '%s' "$recorded" | jq -e 'type == "array" and length == 0' >/dev/null || die "usage error sent a request"

base_manifest > "$checkout/kedgr.yml" || exit 1
printf '\naliases:\n  inspect-context: ps\n' >> "$checkout/kedgr.yml" || exit 1
out=$("$BIN" inspect-context -e "$ENVN" --manifest-dir "$checkout" --context "$PROJECT/$ENVN" 2>&1); code=$?
expect_code "alias refuses forwarded context selector" 2 "$code" "$out"
expect_contains "alias parsed selector refusal" "$out" "--context is not allowed for an alias"
out=$("$BIN" inspect-context -e "$ENVN" --manifest-dir "$checkout" 2>&1); code=$?
expect_code "ordinary alias selection survives" 0 "$code" "$out"
unset KEDGR_ENV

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
