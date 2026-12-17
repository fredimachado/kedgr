#!/bin/bash
# Validate a linked manifest and its selected overlay without contacting an agent.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
export KEDGR_TOKEN_STORE=none
started=$SECONDS

files=$(mktemp -d "$RUN/context-files.XXXXXX") || exit 1
checkout="$files/$PROJECT-checkout"
other="$files/$PROJECT-other"
outside="$files/$ENVN-outside"
mkdir -p "$checkout/.kedgr/compose" "$other" "$outside" || exit 1
cfg="$files/config.json"
cp "$RUN/admin.json" "$cfg" || exit 1
export KEDGR_CONFIG="$files/missing.json"
cat > "$checkout/.kedgr/kedgr.yml" <<YML
project: $PROJECT
apps:
  sample:
    kind: compose
    file: compose/sample.yml
YML
cat > "$checkout/.kedgr/kedgr.$ENVN.yml" <<'YML'
apps:
  sample:
    env:
      plain:
        LOCATION: hidden
YML
cat > "$checkout/.kedgr/compose/sample.yml" <<YML
services:
  sample:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    environment:
      LOCATION: \${LOCATION}
YML
cp "$checkout/.kedgr/kedgr.yml" "$files/base.yml" || exit 1
cp "$checkout/.kedgr/compose/sample.yml" "$files/compose.yml" || exit 1
cd "$outside" || exit 1
out=$("$BIN" context link --config "$cfg" --manifest-dir "$checkout" 2>&1); code=$?
expect_code "link hidden files from outside" 0 "$code" "$out"
cp "$files/config.links.json" "$files/links.original" || exit 1

validate_link() {
  local profile=$1 out code
  out=$("$BIN" config validate --context "$PROJECT/$ENVN" --config "$profile" 2>&1); code=$?
  expect_code "validate linked files offline" 0 "$code" "$out"
  expect_contains "linked validation result" "$out" "manifest valid"
}
validate_link "$cfg"
out=$("$BIN" config validate --context "$PROJECT/$ENVN" --config "$cfg" --json 2>"$files/json.err"); code=$?
expect_code "JSON linked validation" 0 "$code" "$out"
printf '%s' "$out" | jq -e '.warnings | type == "array"' >/dev/null || die "invalid warnings JSON"
[ ! -s "$files/json.err" ] || die "JSON validation wrote stderr"

printf 'project: %s\napps: [\n' "$PROJECT" > "$checkout/kedgr.yml" || exit 1
printf 'project: %s\napps: [\n' "$PROJECT" > "$other/kedgr.yml" || exit 1
for cwd in "$checkout" "$other"; do
  cd "$cwd" || exit 1
  validate_link "$cfg"
done
cd "$outside" || exit 1
printf 'services: [\n' > "$checkout/.kedgr/compose/sample.yml" || exit 1
out=$("$BIN" config validate --context "$PROJECT/$ENVN" --config "$cfg" 2>&1); code=$?
expect_code "invalid linked Compose stops locally" 1 "$code" "$out"
expect_contains "invalid Compose location" "$out" "kedgr.yml:5:5: apps.sample.file: compose file is not valid YAML: compose/sample.yml:1"
cp "$files/compose.yml" "$checkout/.kedgr/compose/sample.yml" || exit 1

overlay_cfg="$files/overlay.json"
overlay_env="${ENVN}bad"
jq --arg p "$PROJECT" --arg e "$ENVN" --arg extra "$overlay_env" '.projects[$p].environments[$extra] = .projects[$p].environments[$e]' "$cfg" > "$overlay_cfg" || die "create overlay profile"
out=$("$BIN" context link --config "$overlay_cfg" --manifest-dir "$checkout/.kedgr" 2>&1); code=$?
expect_code "link overlay profile independently" 0 "$code" "$out"
cat > "$checkout/.kedgr/kedgr.$overlay_env.yml" <<'YML'
apps:
  sample:
    file: missing.yml
YML
validate_link "$overlay_cfg"
out=$("$BIN" config validate --context "$PROJECT/$overlay_env" --config "$overlay_cfg" 2>&1); code=$?
expect_code "selected overlay fails" 1 "$code" "$out"
expect_contains "selected overlay source" "$out" "kedgr.$overlay_env.yml:3:5: apps.sample.file: compose file not found: missing.yml"

out=$("$BIN" config validate --context "$PROJECT/$ENVN" --config "$cfg" --manifest-dir "$checkout/.kedgr" 2>&1); code=$?
expect_code "exact matching override" 0 "$code" "$out"
cmp "$files/links.original" "$files/config.links.json" || die "matching override changed link"
wrong="$files/$PROJECT-wrong"
parent="$files/$PROJECT-parent"
mkdir -p "$wrong" "$parent/.kedgr" || exit 1
sed "s/^project: .*/project: other/" "$files/base.yml" > "$wrong/kedgr.yml" || exit 1
cp "$files/base.yml" "$parent/.kedgr/kedgr.yml" || exit 1
for dir in "$wrong" "$parent"; do
  out=$("$BIN" config validate --context "$PROJECT/$ENVN" --config "$cfg" --manifest-dir "$dir" 2>&1); code=$?
  expect_code "refuse unusable exact override" 1 "$code" "$out"
  expect_contains "override names supplied directory" "$out" "$dir"
  if [ "$dir" = "$wrong" ]; then
    expect_contains "override project diagnostic" "$out" "is for project other"
  else
    expect_contains "parent override is exact" "$out" "is unavailable"
  fi
  cmp "$files/links.original" "$files/config.links.json" || die "refused override changed link"
done

recorder="$files/recorder.json"
export KEDGR_CONTEXT_FILES_TOKEN=recorder-dummy
jq -n --arg p "$PROJECT" --arg e "$ENVN" --arg u "http://$HOOK_LISTEN" '{projects:{($p):{environments:{($e):{url:$u,token_env:"KEDGR_CONTEXT_FILES_TOKEN"}}}}}' > "$recorder" || die "create recorder profile"
out=$("$BIN" context link --config "$recorder" --manifest-dir "$checkout/.kedgr" 2>&1); code=$?
expect_code "link under recorder profile" 0 "$code" "$out"
jq -e --arg p "$PROJECT" --arg d "$checkout/.kedgr" 'keys == [$p] and .[$p] == $d' "$files/recorder.links.json" >/dev/null || die "recorder mapping differs"
cp "$files/recorder.links.json" "$files/recorder.original" || exit 1
validate_link "$recorder"

empty_recorder() {
  local recorded
  recorded=$(hook_requests) || die "list recorded requests"
  printf '%s' "$recorded" | jq -e 'type == "array" and length == 0' >/dev/null || die "offline command sent a request"
}
hook_reset || die "reset recorder"
empty_recorder
# The read selector is integrated separately from offline file validation.
out=$("$BIN" ps --project "$PROJECT" -e "$ENVN" --config "$recorder" 2>&1); code=$?
expect_code "recorder positive control refuses HTTP 204" 1 "$code" "$out"
expect_contains "recorder HTTP diagnostic" "$out" "204"
recorded=$(hook_requests) || die "list positive control requests"
printf '%s' "$recorded" | jq -e --arg path "/v1/projects/$PROJECT/environments/$ENVN/apps" 'length == 1 and .[0].method == "GET" and .[0].path == $path' >/dev/null || die "recorder control request differs"
hook_reset || die "reset after positive control"
empty_recorder

for failure in absent moved unreadable mismatch; do
  hook_reset || die "reset before local refusal"
  empty_recorder
  case $failure in
    absent) printf '{}\n' > "$files/recorder.links.json" || exit 1 ;;
    moved) mv "$checkout/.kedgr" "$checkout/moved" || exit 1 ;;
    unreadable)
      rm "$checkout/.kedgr/kedgr.yml" || exit 1
      mkdir "$checkout/.kedgr/kedgr.yml" || exit 1 ;;
    mismatch) sed "s/^project: .*/project: other/" "$files/base.yml" > "$checkout/.kedgr/kedgr.yml" || exit 1 ;;
  esac
  out=$("$BIN" config validate --context "$PROJECT/$ENVN" --config "$recorder" 2>&1); code=$?
  expect_code "refuse $failure linked source offline" 1 "$code" "$out"
  expect_contains "$failure relinking guidance" "$out" "use context link from its checkout"
  case $failure in
    absent) expect_contains "absent link diagnostic" "$out" "no manifest directory is linked" ;;
    moved|unreadable) expect_contains "$failure file diagnostic" "$out" "is unavailable" ;;
    mismatch) expect_contains "mismatched project diagnostic" "$out" "is for project other" ;;
  esac
  empty_recorder
  case $failure in
    absent) cp "$files/recorder.original" "$files/recorder.links.json" || exit 1 ;;
    moved) mv "$checkout/moved" "$checkout/.kedgr" || exit 1 ;;
    unreadable) rmdir "$checkout/.kedgr/kedgr.yml" || exit 1 ;;
  esac
  cp "$files/base.yml" "$checkout/.kedgr/kedgr.yml" || exit 1
  validate_link "$recorder"
  empty_recorder
done

for cmd in job backup token config; do
  case $cmd in
    job) sub=run; usage='usage: job run NAME | job logs NAME [--run ID] | job cancel NAME' ;;
    backup) sub=run; usage='usage: backup list [--backup NAME] | backup run NAME' ;;
    token) sub=create; usage='usage: token create NAME' ;;
    config) sub=unknown; usage='config requires show or validate' ;;
  esac
  out=$("$BIN" "$cmd" "$sub" --context "$PROJECT/$ENVN" -e "$ENVN" --config "$outside" 2>&1); code=$?
  expect_code "malformed $cmd gets usage before configuration" 2 "$code" "$out"
  expect_contains "malformed $cmd usage" "$out" "$usage"
done
cp "$files/links.original" "$files/config.links.json" || exit 1
cp "$files/recorder.original" "$files/recorder.links.json" || exit 1
validate_link "$cfg"
validate_link "$recorder"
echo "context files duration: $((SECONDS - started))s"
finish
