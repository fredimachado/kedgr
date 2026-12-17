#!/bin/bash
# Validate, deploy and apply a linked manifest and its selected overlay from outside the checkout, and refuse every local
# source problem before the first request.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
die() { fail "context files fixture" "$1"; finish; }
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
  local profile=$1 cli=${2:-$BIN} out code
  out=$("$cli" config validate --context "$PROJECT/$ENVN" --config "$profile" 2>&1); code=$?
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

# Deploy, apply and plan through the link against the real agent. The working directory never holds the manifest that is
# used: first an empty directory, then a second checkout of the same project with its own overlay marker.
linked="$checkout/.kedgr"
second="$files/$PROJECT-second"
mkdir -p "$second/.kedgr/compose" || exit 1
history_json() {
  local out
  out=$("$BIN" history "$1" --project "$PROJECT" -e "$ENVN" --config "$cfg" --json </dev/null) || return 1
  jq -cS . <<< "$out"
}
# expect_location NAME WANT OTHER: the running app's LOCATION, read with ordinary selectors, is WANT and not OTHER. exec
# prints the operation's summary after the command's own output, so the value is matched as a whole line.
expect_location() {
  local out code
  out=$("$BIN" exec sample --service sample --project "$PROJECT" -e "$ENVN" --config "$cfg" -- printenv LOCATION </dev/null 2>&1); code=$?
  expect_code "$1: exec succeeds" 0 "$code" "$out"
  if printf '%s\n' "$out" | grep -Fxq -- "$2" && ! printf '%s\n' "$out" | grep -Fxq -- "$3"; then
    pass "$1"
  else
    fail "$1" "LOCATION is not exactly $2"
    detail_block "$out"
  fi
}
cd "$outside" || exit 1
before=$(history_json sample) || die "read sample history before the dry run"
out=$("$BIN" deploy sample --context "$PROJECT/$ENVN" --config "$cfg" --dry-run --request-id "ctx-$ENVN-$(openssl rand -hex 6)" 2>&1); code=$?
expect_code "linked Compose dry run from outside" 0 "$code" "$out"
after=$(history_json sample) || die "read sample history after the dry run"
expect_eq "the linked dry run recorded nothing" "$before" "$after"
# The harness journals names from a manifest directory; it does not resolve links.
record_deploy "$PROJECT" "$ENVN" sample --manifest-dir "$linked" || die "journal the linked deploy's names"
# deploy follows the operation to its terminal outcome and exits 0 only when it succeeded.
out=$("$BIN" deploy sample --context "$PROJECT/$ENVN" --config "$cfg" 2>&1); code=$?
expect_code "linked Compose deploy from an empty directory" 0 "$code" "$out"
expect_location "the linked overlay reached the container" hidden second
out=$("$BIN" ps --context "$PROJECT/$ENVN" --config "$cfg" --json 2>&1); code=$?
expect_code "ps through the link" 0 "$code" "$out"
jq -e 'type == "array" and length == 1 and .[0].app_key == "sample"' <<< "$out" >/dev/null || die "ps does not show exactly the sample app: $out"

{ cat "$files/base.yml"; printf 'aliases:\n  context-marker: ps\n'; } > "$files/aliased.yml" || exit 1
cp "$files/aliased.yml" "$linked/kedgr.yml" || exit 1
out=$("$BIN" apply --context "$PROJECT/$ENVN" --config "$cfg" --dry-run 2>&1); code=$?
expect_code "linked apply dry run" 0 "$code" "$out"
expect_contains "the dry run names the linked setting" "$out" "aliases: + context-marker"
expect_contains "the dry run would change the settings" "$out" "would change the environment settings"
out=$("$BIN" apply --context "$PROJECT/$ENVN" --config "$cfg" 2>&1); code=$?
expect_code "linked apply" 0 "$code" "$out"
expect_contains "apply names the linked setting" "$out" "aliases: + context-marker"
out=$("$BIN" apply --context "$PROJECT/$ENVN" --config "$cfg" --dry-run 2>&1); code=$?
expect_code "repeat linked apply dry run" 0 "$code" "$out"
expect_contains "the linked setting was applied" "$out" "no changes"

# The second checkout declares only sample, so a plan of web can come only from the linked checkout.
cp "$files/aliased.yml" "$second/.kedgr/kedgr.yml" || exit 1
cp "$files/compose.yml" "$second/.kedgr/compose/sample.yml" || exit 1
printf 'apps:\n  sample:\n    env:\n      plain:\n        LOCATION: second\n' > "$second/.kedgr/kedgr.$ENVN.yml" || exit 1
{
  cat "$files/base.yml"
  cat <<YML
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
aliases:
  context-marker: ps
YML
} > "$files/full.yml" || exit 1
cp "$files/full.yml" "$linked/kedgr.yml" || exit 1
cd "$second" || exit 1
web_before=$(history_json web) || die "read web history before the dry runs"
sample_before=$(history_json sample) || die "read sample history before the dry runs"
for form in tag digest batch; do
  case $form in
    tag) args=(deploy web --version v1) ;;
    digest) args=(deploy web --version "$WEB_V1_DIGEST") ;;
    batch) args=(deploy --version v1) ;;
  esac
  out=$("$BIN" "${args[@]}" --context "$PROJECT/$ENVN" --config "$cfg" --dry-run 2>&1); code=$?
  expect_code "linked $form dry run from the second checkout" 0 "$code" "$out"
  expect_contains "the $form plan names web" "$out" "web"
done
web_after=$(history_json web) || die "read web history after the dry runs"
sample_after=$(history_json sample) || die "read sample history after the dry runs"
expect_eq "the dry runs left the web history alone" "$web_before" "$web_after"
expect_eq "the dry runs left the sample history alone" "$sample_before" "$sample_after"
record_deploy "$PROJECT" "$ENVN" sample --manifest-dir "$second/.kedgr" || die "journal the override deploy's names"
out=$("$BIN" deploy sample --context "$PROJECT/$ENVN" --config "$cfg" --manifest-dir "$second/.kedgr" 2>&1); code=$?
expect_code "deploy from the matching override" 0 "$code" "$out"
expect_location "the override's overlay reached the container" second hidden
record_deploy "$PROJECT" "$ENVN" sample --manifest-dir "$linked" || die "journal the linked deploy's names again"
out=$("$BIN" deploy sample --context "$PROJECT/$ENVN" --config "$cfg" 2>&1); code=$?
expect_code "linked deploy from inside the second checkout" 0 "$code" "$out"
expect_location "the linked overlay wins over the working directory" hidden second
cmp "$files/links.original" "$files/config.links.json" || die "a deploy changed the link"
cd "$outside" || exit 1

# The recorder answers every request with 204. A release-stamped CLI and a min_version make each change ask the agent for
# its release first, so a refusal that sends nothing happened before that lookup too.
stamped_cli="$RUN/kedgr-context-stamped"
stamped "$stamped_cli" v0.9.5 "$SRC" || die "build the stamped CLI"
{ printf 'min_version: 0.9.0\n'; cat "$files/full.yml"; } > "$files/base.yml" || exit 1
cp "$files/base.yml" "$linked/kedgr.yml" || exit 1
recorder="$files/recorder.json"
export KEDGR_CONTEXT_FILES_TOKEN=recorder-dummy
jq -n --arg p "$PROJECT" --arg e "$ENVN" --arg u "http://$HOOK_LISTEN" '{projects:{($p):{environments:{($e):{url:$u,token_env:"KEDGR_CONTEXT_FILES_TOKEN"}}}}}' > "$recorder" || die "create recorder profile"
out=$("$stamped_cli" context link --config "$recorder" --manifest-dir "$linked" 2>&1); code=$?
expect_code "link under recorder profile" 0 "$code" "$out"
jq -e --arg p "$PROJECT" --arg d "$linked" 'keys == [$p] and .[$p] == $d' "$files/recorder.links.json" >/dev/null || die "recorder mapping differs"
cp "$files/recorder.links.json" "$files/recorder.original" || exit 1
validate_link "$recorder" "$stamped_cli"

empty_recorder() {
  local recorded
  recorded=$(hook_requests) || die "list recorded requests"
  printf '%s' "$recorded" | jq -e 'type == "array" and length == 0' >/dev/null || die "a refused command sent a request: $recorded"
}
hook_reset || die "reset recorder"
empty_recorder
prefix="/v1/projects/$PROJECT/environments/$ENVN"
out=$("$stamped_cli" ps --context "$PROJECT/$ENVN" --config "$recorder" 2>&1); code=$?
expect_code "recorder positive control refuses HTTP 204" 1 "$code" "$out"
expect_contains "recorder HTTP diagnostic" "$out" "HTTP 204"
recorded=$(hook_requests) || die "list positive control requests"
printf '%s' "$recorded" | jq -e --arg path "$prefix/apps" 'length == 1 and .[0].method == "GET" and .[0].path == $path' >/dev/null || die "recorder control request differs: $recorded"
hook_reset || die "reset after positive control"
empty_recorder
out=$("$stamped_cli" deploy sample --context "$PROJECT/$ENVN" --config "$recorder" --dry-run 2>&1); code=$?
[ "$code" -ne 0 ] || die "the recorder cannot answer a deploy, yet the dry run succeeded: $out"
recorded=$(hook_requests) || die "list linked dry run requests"
if printf '%s' "$recorded" | jq -e --arg prefix "$prefix" '
  length >= 1 and all(.[]; .path | startswith($prefix + "/")) and
  any(.[]; .method == "POST" and .path == $prefix + "/deploys" and ((.body | fromjson) | .app == "sample" and .dry_run == true))' >/dev/null; then
  pass "the linked dry run reached the recorder"
else
  fail "the linked dry run reached the recorder" "recorded: $recorded; output: $out"
fi
hook_reset || die "reset after the linked dry run"
empty_recorder

# Each local failure is refused before any request by validation, a single deploy, a deploy of every app and apply.
run_linked() {
  case $1 in
    validate) "$stamped_cli" config validate --context "$PROJECT/$ENVN" --config "$recorder" ;;
    single) "$stamped_cli" deploy sample --context "$PROJECT/$ENVN" --config "$recorder" --dry-run ;;
    batch) "$stamped_cli" deploy --version v1 --context "$PROJECT/$ENVN" --config "$recorder" --dry-run ;;
    apply) "$stamped_cli" apply --context "$PROJECT/$ENVN" --config "$recorder" --dry-run ;;
  esac
}
for failure in absent moved unreadable mismatch corrupt; do
  for cmd in validate single batch apply; do
    hook_reset || die "reset before local refusal"
    empty_recorder
    case $failure in
      absent) printf '{}\n' > "$files/recorder.links.json" || exit 1 ;;
      moved) mv "$linked" "$checkout/moved" || exit 1 ;;
      unreadable)
        rm "$linked/kedgr.yml" || exit 1
        mkdir "$linked/kedgr.yml" || exit 1 ;;
      mismatch) sed "s/^project: .*/project: other/" "$files/base.yml" > "$linked/kedgr.yml" || exit 1 ;;
      corrupt) printf 'broken' > "$files/recorder.links.json" || exit 1 ;;
    esac
    out=$(run_linked "$cmd" 2>&1); code=$?
    expect_code "refuse $failure source for $cmd" 1 "$code" "$out"
    case $failure in
      absent) expect_contains "$cmd absent link diagnostic" "$out" "no manifest directory is linked" ;;
      moved) expect_contains "$cmd moved directory names the saved source" "$out" "linked manifest directory $linked is unavailable" ;;
      unreadable) expect_contains "$cmd unreadable manifest diagnostic" "$out" "is unavailable: read $linked/kedgr.yml" ;;
      mismatch) expect_contains "$cmd mismatched project diagnostic" "$out" "the manifest in $linked is for project other, not $PROJECT" ;;
      corrupt) expect_contains "$cmd invalid links diagnostic" "$out" "invalid project links: $files/recorder.links.json" ;;
    esac
    case $failure in
      corrupt) ;;
      *) expect_contains "$cmd $failure relinking guidance" "$out" "use context link from its checkout" ;;
    esac
    case $failure in
      absent) ;;
      *) expect_not_contains "$cmd $failure is not reported as a missing link" "$out" "no manifest directory is linked" ;;
    esac
    empty_recorder
    case $failure in
      absent|corrupt) cp "$files/recorder.original" "$files/recorder.links.json" || exit 1 ;;
      moved) mv "$checkout/moved" "$linked" || exit 1 ;;
      unreadable) rmdir "$linked/kedgr.yml" || exit 1 ;;
    esac
    cp "$files/base.yml" "$linked/kedgr.yml" || exit 1
    cmp "$files/recorder.original" "$files/recorder.links.json" || die "the recorder mapping was not restored"
    validate_link "$recorder" "$stamped_cli"
    empty_recorder
  done
done

# Usage mistakes stop with exit 2 before configuration, credentials or a request, and leave the link alone.
deploy_usage='usage: kedgr deploy [APP] --context PROJECT/ENV [flags]'
apply_usage='usage: kedgr apply --context PROJECT/ENV'
for refusal in combined repeated extra-app apply-positional single-tail batch-tail apply-tail batch-adopt; do
  case $refusal in
    combined) args=(deploy sample --context "$PROJECT/$ENVN" -e "$ENVN"); want="--context cannot be repeated or combined with --project or -e" ;;
    repeated) args=(apply --context "$PROJECT/$ENVN" --project "$PROJECT"); want="--context cannot be repeated or combined with --project or -e" ;;
    extra-app) args=(deploy sample web --context "$PROJECT/$ENVN"); want=$deploy_usage ;;
    apply-positional) args=(apply sample --context "$PROJECT/$ENVN"); want=$apply_usage ;;
    single-tail) args=(deploy sample --context "$PROJECT/$ENVN" -- --dry-run); want=$deploy_usage ;;
    batch-tail) args=(deploy --context "$PROJECT/$ENVN" -- --dry-run); want=$deploy_usage ;;
    apply-tail) args=(apply --context "$PROJECT/$ENVN" -- --dry-run); want=$apply_usage ;;
    batch-adopt) args=(deploy --adopt --context "$PROJECT/$ENVN"); want="--adopt needs an app: kedgr deploy APP --adopt" ;;
  esac
  hook_reset || die "reset before usage refusal"
  empty_recorder
  out=$("$stamped_cli" "${args[@]}" --config "$recorder" 2>&1); code=$?
  expect_code "$refusal refused as usage" 2 "$code" "$out"
  expect_contains "$refusal usage diagnostic" "$out" "$want"
  empty_recorder
  cmp "$files/recorder.original" "$files/recorder.links.json" || die "$refusal changed the recorder mapping"
done
validate_link "$recorder" "$stamped_cli"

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
validate_link "$recorder" "$stamped_cli"

# The ordinary profile still selects without --context.
out=$("$BIN" ps --project "$PROJECT" -e "$ENVN" --config "$cfg" --json 2>&1); code=$?
expect_code "ordinary ps" 0 "$code" "$out"
jq -e 'type == "array" and length == 1 and .[0].app_key == "sample"' <<< "$out" >/dev/null || die "ordinary ps differs: $out"
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$linked" 2>&1); code=$?
expect_code "ordinary validation of the checkout" 0 "$code" "$out"
expect_location "ordinary exec reads the app" hidden second
echo "context files duration: $((SECONDS - started))s"
finish
