#!/bin/bash
# Read a selected hosted environment without a checkout or working links file.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
started=$SECONDS
die() { fail "context reads fixture" "$1"; finish; }
SECOND=$PROJECT-two
add_environment "$SECOND" "$ENVN" || die "could not add second environment"
out=$(env_cmd "$SECOND" "$ENVN" deploy web --version v1 2>&1); code=$?
expect_code "deploy selected project's web" 0 "$code" "$out"
profiles=$(mktemp -d "$RUN/context-reads.XXXXXX") || exit 1
profile=$profiles/reads.json
recorder=$profiles/recorder.json
cp "$RUN/admin.json" "$profile" || exit 1
mkdir "$profiles/outside" || exit 1
cd "$profiles/outside" || exit 1
export KEDGR_CONFIG="$profile" KEDGR_ENV=invalid/name

read_selected() {
  local out code
  out=$("$BIN" ps --context "$SECOND/$ENVN" --json 2>&1); code=$?
  expect_code "ps selects second context" 0 "$code" "$out"
  jq -e --arg name "$SECOND-$ENVN-web-main" 'length == 1 and .[0].app_key == "web" and .[0].roles[0].docker_name == $name' <<< "$out" >/dev/null || die "wrong selected inventory"
  out=$("$BIN" logs web --context "$SECOND/$ENVN" --tail 5 2>&1); code=$?
  expect_code "logs selects second context" 0 "$code" "$out"
  [ -n "$out" ] || die "selected logs are empty"
  for order in before after; do
    if [ "$order" = before ]; then
      out=$("$BIN" server --context "$SECOND/$ENVN" list --json 2>&1); code=$?
    else
      out=$("$BIN" server list --context "$SECOND/$ENVN" --json 2>&1); code=$?
    fi
    expect_code "server context $order list" 0 "$code" "$out"
    jq -e 'type == "array" and length > 0 and any(.[]; .agent == true)' <<< "$out" >/dev/null || die "selected servers missing agent"
  done
}
read_selected
out=$("$BIN" ps --context "$PROJECT/$ENVN" --json 2>&1); code=$?
expect_code "first project inventory" 0 "$code" "$out"
jq -e 'type == "array" and length == 0' <<< "$out" >/dev/null || die "first project should have no apps"
variable=$(env_var "$SECOND" "$ENVN")
saved=${!variable}
unset "$variable"
out=$("$BIN" ps --context "$SECOND/$ENVN" --json 2>&1); code=$?
expect_code "selected credential is required" 1 "$code" "$out"
expect_contains "selected missing-token diagnostic" "$out" "no token for $SECOND/$ENVN"
export "$variable=$saved"
printf '{' > "$profiles/reads.links.json" || exit 1
read_selected
out=$("$BIN" ps --project "$SECOND" -e "$ENVN" --json 2>&1); code=$?
expect_code "ordinary ps ignores broken links" 0 "$code" "$out"
jq -e 'length == 1 and .[0].app_key == "web"' <<< "$out" >/dev/null || die "ordinary inventory differs"

# The recorder stores only a dedicated dummy credential.
export KEDGR_READ_RECORDER_TOKEN=read-recorder-dummy
"$BIN" context add --project "$PROJECT" -e "$ENVN" --url "http://$HOOK_LISTEN" --token-env KEDGR_READ_RECORDER_TOKEN --config "$recorder" >/dev/null || die "could not configure recorder"
empty_recorder() {
  local requests
  hook_reset || die "could not reset recorder"
  requests=$(hook_requests) || die "could not list reset recorder"
  jq -e 'type == "array" and length == 0' <<< "$requests" >/dev/null || die "recorder reset is not empty"
}
empty_recorder
out=$("$BIN" ps --context "$PROJECT/$ENVN" --config "$recorder" 2>&1); code=$?
expect_code "recorder positive control" 1 "$code" "$out"
expect_contains "recorder returns HTTP 204" "$out" "HTTP 204"
requests=$(hook_requests) || die "could not list positive control"
jq -e --arg path "/v1/projects/$PROJECT/environments/$ENVN/apps" 'type == "array" and length == 1 and .[0].method == "GET" and .[0].path == $path' <<< "$requests" >/dev/null || die "wrong positive-control request"
empty_recorder
for refusal in mixed missing extra mutation unsupported; do
  empty_recorder
  case $refusal in
    mixed) args=(ps --context "$PROJECT/$ENVN" -e "$ENVN"); diagnostic="combined" ;;
    missing) args=(logs --context "$PROJECT/$ENVN"); diagnostic="usage: kedgr logs APP" ;;
    extra) args=(ps extra --context "$PROJECT/$ENVN"); diagnostic="usage: kedgr ps" ;;
    mutation) args=(server drain worker --context "$PROJECT/$ENVN"); diagnostic="context" ;;
    unsupported) args=(doctor --context "$PROJECT/$ENVN"); diagnostic="unknown flag --context" ;;
  esac
  out=$("$BIN" "${args[@]}" --config "$recorder" 2>&1); code=$?
  expect_code "$refusal refuses before request" 2 "$code" "$out"
  expect_contains "$refusal diagnostic" "$out" "$diagnostic"
  requests=$(hook_requests) || die "could not list refused requests"
  jq -e 'type == "array" and length == 0' <<< "$requests" >/dev/null || die "$refusal sent a request"
  pass "$refusal sent zero requests"
done
printf 'context-reads measured duration: %s seconds\n' "$((SECONDS-started))"
finish
