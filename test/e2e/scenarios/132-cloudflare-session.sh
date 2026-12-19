#!/bin/bash
# Verify cross-process Cloudflare session persistence, status, logout, revocation, disabled storage, and MCP isolation.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"

work=$(mktemp -d "$RUN/cf-session.XXXXXX") || exit 1
empty="$work/empty"
mkdir -p "$empty" || exit 1
token_file="$work/token"
cf_pid="$RUN/fakecloudflare-132.pid"
cf_log="$LOG/fakecloudflare-132.log"
client_id="000000000000000000000000000000a1"
login_pid=""
reader1=""
reader2=""
barrier=""
fake_started=""

die() { fail "$1" "${2:-}"; finish; }

cleanup() {
  if [ -n "$barrier" ]; then curl_local -X DELETE "http://$addr/_fake/barriers?id=$barrier" >/dev/null 2>&1 || :; fi
  for pid in "$reader1" "$reader2"; do
    if [ -n "$pid" ]; then kill -TERM "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
  done
  if [ -n "$login_pid" ] && kill -0 "$login_pid" 2>/dev/null; then
    kill -TERM "$login_pid" 2>/dev/null || :
    wait "$login_pid" 2>/dev/null || :
  fi
  if [ -n "$fake_started" ]; then
    stop_proc "$cf_pid" "$CF_BIN" || :
  fi
  rm -rf "$work"
}
trap cleanup EXIT

(umask 077; openssl rand -hex 32 >"$token_file") || die "create fake token file"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "acct-132" -token-file "$token_file" -zones example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "fake Cloudflare serving line" grep -Eq "$serving" "$cf_log" || die "start fake Cloudflare"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
[ -n "$addr" ] || die "read fake Cloudflare address"

cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure OAuth runtime"
export KEDGR_CONFIG="$work/missing-config.json"
unset CI

configure_fake_oauth() {
  local cb=$1
  local payload
  payload=$(jq -cn --arg cid "$client_id" --arg cb "$cb" '{
    client_id: $cid,
    grant_id: "grant-132",
    redirect_uri: $cb,
    scopes: ["account-settings.read", "zone.read", "account-api-tokens.write", "argotunnel.write", "dns.write", "offline_access"],
    accounts: ["acct-132"],
    expires_in: 3600
  }') || return 1
  curl_local -f -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/oauth" >/dev/null
}

reset_calls() {
  curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null
}

get_calls() {
  curl_local -f "http://$addr/_fake/calls"
}

extract_start_url() {
  grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$1" | sed -n '1p'
}

fetch_location() {
  curl_local -o /dev/null -D - "$1" | tr -d '\r' | sed -En 's/^[Ll]ocation: (.*)$/\1/p' | sed -n '1p'
}

fetch_status() {
  curl_local -o /dev/null -w '%{http_code}' "$1"
}

complete_headless_login() {
  local tag=$1
  local out_file="$work/out-$tag"
  local err_file="$work/err-$tag"
  shift
  "$CF_CLI_BIN" cloudflare login --no-browser "$@" >"$out_file" 2>"$err_file" </dev/null &
  login_pid=$!
  wait_for "start link ($tag)" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$err_file" || return 1
  local start_url cb_host cb_uri loc cb_url st
  start_url=$(extract_start_url "$err_file")
  cb_host=${start_url#http://}
  cb_host=${cb_host%%/*}
  cb_uri="http://$cb_host/oauth/callback"
  configure_fake_oauth "$cb_uri" || return 1
  loc=$(fetch_location "$start_url") || return 1
  cb_url=$(fetch_location "$loc") || return 1
  st=$(fetch_status "$cb_url") || return 1
  [ "$st" = "200" ] || return 1
  wait "$login_pid"
  local rc=$?
  login_pid=""
  return "$rc"
}

cd "$empty" || die "enter empty directory"

# 1. Headless login in an isolated runtime with the tagged file store enabled.
reset_calls || die "reset calls"
complete_headless_login step1 --json; code=$?
out1=$(cat "$work/out-step1")
expect_code "persistent login succeeds" 0 "$code" "$out1"
if jq -e '.state == "signed_in" and .persistent == true and .storage == "test file store" and (.granted | length == 6)' <<<"$out1" >/dev/null; then
  pass "step 1 saved persistent session"
else
  fail "step 1 saved persistent session" "$out1"
fi

# 2. Second CLI process inspects status without refreshing or using KEDGR_ENV.
reset_calls || die "reset calls before status"
out_status=$(KEDGR_ENV="ignored-prod" "$CF_CLI_BIN" cloudflare status --json 2>"$work/err-status"); code=$?
err_status=$(cat "$work/err-status")
expect_code "second process status succeeds" 0 "$code" "$out_status$err_status"
if jq -e '.state == "signed_in" and .persistent == true and .storage == "test file store" and (.granted | length == 6) and (.expires_at != null)' <<<"$out_status" >/dev/null; then
  pass "second process sees saved scopes and expiry"
else
  fail "second process sees saved scopes and expiry" "$out_status"
fi
expect_not_contains "status JSON contains no access token" "$out_status" "fake-access-"
expect_not_contains "status JSON contains no refresh token" "$out_status" "fake-refresh-"
calls_status=$(get_calls) || die "read calls after status"
if jq -e 'length == 0' <<<"$calls_status" >/dev/null; then
  pass "status makes zero provider calls"
else
  fail "status makes zero provider calls" "$calls_status"
fi

# 3. Default logout removes locally and third process reports signed_out with zero provider revocations or child deletions.
out_logout=$("$CF_CLI_BIN" cloudflare logout --json 2>"$work/err-logout"); code=$?
expect_code "default logout succeeds" 0 "$code" "$out_logout"
if jq -e '.local_removed == true and .revoke_requested == false and .revoked == false' <<<"$out_logout" >/dev/null; then
  pass "default logout JSON reports local removal only"
else
  fail "default logout JSON reports local removal only" "$out_logout"
fi
calls_logout=$(get_calls) || die "read calls after default logout"
if jq -e 'length == 0' <<<"$calls_logout" >/dev/null; then
  pass "default logout makes zero provider revocations or child deletions"
else
  fail "default logout makes zero provider revocations or child deletions" "$calls_logout"
fi
out_status2=$("$CF_CLI_BIN" cloudflare status --json 2>&1); code=$?
expect_code "third process signed-out status succeeds" 0 "$code" "$out_status2"
if jq -e '.state == "signed_out" and .persistent == false' <<<"$out_status2" >/dev/null; then
  pass "third process reports signed_out"
else
  fail "third process reports signed_out" "$out_status2"
fi

# 4a. Explicit revocation succeeds: local removed, provider revoked, zero child token deletions.
complete_headless_login step4a --json; code=$?
expect_code "login before explicit revoke succeeds" 0 "$code" "$(cat "$work/out-step4a")"
reset_calls || die "reset calls before revoke"
out_rev=$("$CF_CLI_BIN" cloudflare logout --revoke --json 2>"$work/err-rev"); code=$?
expect_code "logout --revoke succeeds" 0 "$code" "$out_rev"
if jq -e '.local_removed == true and .revoke_requested == true and .revoked == true' <<<"$out_rev" >/dev/null; then
  pass "logout --revoke reports both local removal and provider revocation"
else
  fail "logout --revoke reports both local removal and provider revocation" "$out_rev"
fi
calls_rev=$(get_calls) || die "read calls after revoke"
if jq -e 'length == 1 and .[0].Operation == "revoke" and .[0].Status == 200' <<<"$calls_rev" >/dev/null; then
  pass "logout --revoke calls provider revoke only"
else
  fail "logout --revoke calls provider revoke only" "$calls_rev"
fi
out_status3=$("$CF_CLI_BIN" cloudflare status --json 2>&1); code=$?
expect_code "status after revoke succeeds" 0 "$code" "$out_status3"
if jq -e '.state == "signed_out"' <<<"$out_status3" >/dev/null; then
  pass "status after revoke reports signed_out"
else
  fail "status after revoke reports signed_out" "$out_status3"
fi

# 4b. Explicit revocation with failed provider response still deletes locally and reports both outcomes.
complete_headless_login step4b --json; code=$?
expect_code "login before failed revoke succeeds" 0 "$code" "$(cat "$work/out-step4b")"
reset_calls || die "reset calls before failed revoke"
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d '{"operation":"revoke","phase":"before","mode":"status","status":503}' \
  "http://$addr/_fake/faults" >/dev/null || die "inject revoke fault"
out_rev_fail=$("$CF_CLI_BIN" cloudflare logout --revoke --json 2>"$work/err-rev-fail"); code=$?
expect_code "logout --revoke exits 1 on provider failure" 1 "$code" "$out_rev_fail"
if jq -e '.local_removed == true and .revoke_requested == true and .revoked == false' <<<"$out_rev_fail" >/dev/null; then
  pass "failed revoke still reports local removal and failed revocation"
else
  fail "failed revoke still reports local removal and failed revocation" "$out_rev_fail"
fi
out_status4=$("$CF_CLI_BIN" cloudflare status --json 2>&1); code=$?
expect_code "status after failed revoke succeeds" 0 "$code" "$out_status4"
if jq -e '.state == "signed_out"' <<<"$out_status4" >/dev/null; then
  pass "local session removed despite provider revocation failure"
else
  fail "local session removed despite provider revocation failure" "$out_status4"
fi

# 5. Disabled OAuth storage: session-only login warning and signed-out subsequent process.
cloudflare_oauth_runtime "http://$addr" none "http://127.0.0.1:0/oauth/callback" || die "switch to disabled store"
reset_calls || die "reset calls for disabled store"
complete_headless_login step5; code=$?
out5=$(cat "$work/out-step5")
expect_code "disabled-store login succeeds" 0 "$code" "$out5"
expect_contains "disabled-store login warns session-only" "$out5" "Session-only authentication"
out_status5=$("$CF_CLI_BIN" cloudflare status --json 2>&1); code=$?
expect_code "subsequent process status under disabled store succeeds" 0 "$code" "$out_status5"
if jq -e '.state == "signed_out" and .persistent == false and .storage == "disabled"' <<<"$out_status5" >/dev/null; then
  pass "subsequent process under disabled store is signed_out"
else
  fail "subsequent process under disabled store is signed_out" "$out_status5"
fi

# 6-8. Independent readers serialize refresh and use the persisted replacement twice.
cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "restore persistent discovery store"
complete_headless_login refresh --json; code=$?
expect_code "login before concurrent discovery succeeds" 0 "$code" "$(cat "$work/out-refresh")"
expire_session() {
  python3 - "$KEDGR_E2E_CLOUDFLARE_STATE_DIR" <<'PY'
import json, os, pathlib, sys, time
files = list(pathlib.Path(sys.argv[1]).rglob("*.credential"))
assert len(files) == 1, "expected one isolated test session"
path = files[0]
session = json.loads(path.read_text())
now = int(time.time())
session["i"], session["e"], session["a"] = now - 7200, now - 3600, "expired-test-access"
temporary = path.with_suffix(".expiring")
with open(temporary, "w", opener=lambda p, f: os.open(p, f, 0o600)) as output:
    json.dump(session, output)
os.replace(temporary, path)
PY
}
second_reader_started() {
  [ "$(readlink "/proc/$reader2/exe" 2>/dev/null)" = "$(readlink -f "$CF_CLI_BIN")" ]
}
for round in 1 2; do
  expire_session || die "expire isolated session"
  reset_calls || die "reset concurrent discovery calls"
  armed=$(curl_local -f -X POST -H 'Content-Type: application/json' -d '{"operation":"refresh","client_id":"000000000000000000000000000000a1","grant_id":"grant-132","phase":"before"}' "http://$addr/_fake/barriers") || die "arm refresh barrier"
  barrier=$(jq -er '.id' <<<"$armed") || die "read refresh barrier"
  "$CF_CLI_BIN" cloudflare accounts --json >"$work/reader1-$round" 2>"$work/reader1-err-$round" &
  reader1=$!
  curl_local -f "http://$addr/_fake/barriers?id=$barrier&wait=true" >/dev/null || die "wait for first refresh arrival"
  "$CF_CLI_BIN" cloudflare accounts --json >"$work/reader2-$round" 2>"$work/reader2-err-$round" &
  reader2=$!
  wait_for "second discovery process started" second_reader_started || die "observe second discovery start"
  curl_local -f -X DELETE "http://$addr/_fake/barriers?id=$barrier" >/dev/null || die "release refresh barrier"
  barrier=""
  wait "$reader1"; code1=$?; reader1=""
  wait "$reader2"; code2=$?; reader2=""
  expect_code "round $round first reader succeeds" 0 "$code1" "$(cat "$work/reader1-err-$round")"
  expect_code "round $round second reader succeeds" 0 "$code2" "$(cat "$work/reader2-err-$round")"
  for output in "$work/reader1-$round" "$work/reader2-$round"; do
    if jq -e '(.accounts|length)==1 and .accounts[0].id=="acct-132"' "$output" >/dev/null; then pass "round $round reader returns requested account"; else fail "round $round reader returns requested account"; fi
  done
  calls=$(get_calls) || die "read concurrent discovery calls"
  if jq -e '([.[]|select(.Operation=="refresh" and .Status==200)]|length)==1 and ([.[]|select(.Operation=="accounts_list" and .Status==200)]|length)==2 and length==3' <<<"$calls" >/dev/null; then pass "round $round uses one refresh and two listings"; else fail "round $round uses one refresh and two listings" "$calls"; fi
done
expire_session || die "expire before unavailable refresh"
reset_calls || die "reset calls before refresh failures"
curl_local -f -X POST -H 'Content-Type: application/json' -d '{"operation":"refresh","phase":"before","mode":"status","status":503}' "http://$addr/_fake/faults" >/dev/null || die "inject refresh outage"
out=$("$CF_CLI_BIN" cloudflare accounts --json 2>"$work/refresh-outage"); code=$?
expect_code "refresh outage refuses discovery" 1 "$code" "$out"
expect_contains "refresh outage reports unavailable" "$(cat "$work/refresh-outage")" "unavailable"
expect_not_contains "outage does not demand reauthentication" "$(cat "$work/refresh-outage")" "kedgr cloudflare login"
configure_fake_oauth "http://127.0.0.1:8976/oauth/callback" || die "retain grant before revoking"
curl_local -f -X POST -H 'Content-Type: application/json' -d '{"client_id":"000000000000000000000000000000a1","grant_id":"grant-132","redirect_uri":"http://127.0.0.1:8976/oauth/callback","revoked":true}' "http://$addr/_fake/oauth" >/dev/null || die "revoke test grant"
out=$("$CF_CLI_BIN" cloudflare accounts --json 2>"$work/refresh-refused"); code=$?
expect_code "refused refresh refuses discovery" 1 "$code" "$out"
expect_contains "refused refresh requests reauthentication" "$(cat "$work/refresh-refused")" "kedgr cloudflare login"
calls=$(get_calls) || die "read refresh failure calls"
if jq -e 'length==2 and all(.[];.Operation=="refresh")' <<<"$calls" >/dev/null; then pass "failed refreshes never list accounts"; else fail "failed refreshes never list accounts" "$calls"; fi

# MCP never opens or calls the Cloudflare OAuth runtime even when isolated env vars are present.
cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "restore files store for MCP check"
reset_calls || die "reset calls before MCP check"
mcp_cfg="$work/mcp.json"
jq -n --arg p "$PROJECT" --arg e "$ENVN" '{projects:{($p):{environments:{($e):{url:"http://127.0.0.1:1",token_env:"KEDGR_MCP_MISSING_132"}}}}}' >"$mcp_cfg" || die "write mcp config"
out_mcp=$(unset KEDGR_MCP_MISSING_132; "$CF_CLI_BIN" mcp -e "$ENVN" --project "$PROJECT" --config "$mcp_cfg" 2>&1 </dev/null); code=$?
if [ "$code" -ne 0 ]; then
  pass "MCP with missing agent credential exits non-zero"
else
  fail "MCP with missing agent credential exits non-zero" "$out_mcp"
fi
calls_mcp=$(get_calls) || die "read calls after MCP"
if jq -e 'length == 0' <<<"$calls_mcp" >/dev/null; then
  pass "MCP makes zero Cloudflare OAuth calls"
else
  fail "MCP makes zero Cloudflare OAuth calls" "$calls_mcp"
fi

finish
