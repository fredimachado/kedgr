#!/bin/bash
# Verify paged discovery from an empty directory with isolated OAuth credentials.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"

work=$(mktemp -d "$RUN/cf-discovery.XXXXXX") || exit 1
mkdir -p "$work/empty" || exit 1
cf_pid="$RUN/fakecloudflare-133.pid"
cf_log="$LOG/fakecloudflare-133.log"
login_pid=""
fake_started=""
die() { fail "$1" "${2:-}"; finish; }
cleanup() {
  if [ -n "$login_pid" ] && kill -0 "$login_pid" 2>/dev/null; then
    kill -TERM "$login_pid" 2>/dev/null || :
    wait "$login_pid" 2>/dev/null || :
  fi
  if [ -n "$fake_started" ]; then stop_proc "$cf_pid" "$CF_BIN" || :; fi
  rm -rf "$work"
}
trap cleanup EXIT
(umask 077; openssl rand -hex 32 >"$work/token") || die "create fake token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account acct-133 -token-file "$work/token" -zones unused.test
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "discovery fake ready" grep -Eq "$serving" "$cf_log" || die "start discovery fake"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
[ -n "$addr" ] || die "read discovery fake address"
cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure discovery runtime"
export KEDGR_CONFIG="$work/missing.json"
# A manual ingress override must never receive the operator OAuth credential.
export KEDGR_CLOUDFLARE_API_URL="http://127.0.0.1:1/client/v4"
cd "$work/empty" || die "enter empty directory"

out=$("$CF_CLI_BIN" cloudflare accounts --json 2>"$work/signed-out"); code=$?
expect_code "signed-out discovery refuses without browser" 1 "$code" "$out"
expect_contains "signed-out discovery gives login guidance" "$(cat "$work/signed-out")" "kedgr cloudflare login"
"$CF_CLI_BIN" cloudflare login --permissions discovery --no-browser --json >"$work/login" 2>"$work/login-err" </dev/null &
login_pid=$!
wait_for "discovery login start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/' "$work/login-err" || die "capture discovery start link"
start=$(grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/login-err" | sed -n '1p')
cb_host=${start#http://}; cb_host=${cb_host%%/*}
payload=$(jq -cn --arg cb "http://$cb_host/oauth/callback" '{
  client_id:"000000000000000000000000000000a1",grant_id:"grant-133",redirect_uri:$cb,
  scopes:["account-settings.read","zone.read","offline_access"],accounts:["account-133-a","account-133-b"],
  account_fixtures:[{id:"account-133-a",name:"Same name"},{id:"account-133-b",name:"Same name"}],
  zone_fixtures:([{account_id:"account-133-a",name:"example.com"},{account_id:"account-133-a",name:"notexample.com"},
    {account_id:"account-133-b",name:"shop.example.com"},{account_id:"account-133-b",name:"other.test"}]
    + [range(0;101) | {account_id:"account-133-a",name:("zone"+tostring+".example.com")}])
}') || die "build discovery fixtures"
curl_local -f -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/oauth" >/dev/null || die "seed discovery fixtures"
location() { curl_local -o /dev/null -D - "$1" | tr -d '\r' | sed -En 's/^[Ll]ocation: (.*)$/\1/p' | sed -n '1p'; }
authorize=$(location "$start") || die "open discovery start link"
callback=$(location "$authorize") || die "authorize discovery"
curl_local -f "$callback" >/dev/null || die "complete discovery callback"
wait "$login_pid"; code=$?; login_pid=""
expect_code "discovery-only login succeeds" 0 "$code" "$(cat "$work/login")"
if jq -e '.persistent and .account_count == 2' "$work/login" >/dev/null; then pass "login counts both accessible accounts"; else fail "login counts both accessible accounts"; fi

out=$("$CF_CLI_BIN" cloudflare accounts --json 2>"$work/accounts-err"); code=$?
expect_code "accounts work without checkout" 0 "$code" "$out$(cat "$work/accounts-err")"
if jq -e '(.accounts|length)==2 and .accounts[0].id=="account-133-a" and .accounts[1].id=="account-133-b" and .accounts[0].name==.accounts[1].name' <<<"$out" >/dev/null; then pass "equal account names retain distinct IDs"; else fail "equal account names retain distinct IDs" "$out"; fi
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset discovery calls"
out=$("$CF_CLI_BIN" cloudflare zones --json 2>"$work/zones-err"); code=$?
expect_code "all-account zone discovery succeeds" 0 "$code" "$out$(cat "$work/zones-err")"
if jq -e '(.zones|length)==105 and any(.zones[];.name=="example.com" and .account_id=="account-133-a") and any(.zones[];.name=="shop.example.com" and .account_id=="account-133-b") and any(.zones[];.name=="notexample.com") and .zones==(.zones|sort_by(.account_id,.name,.id))' <<<"$out" >/dev/null; then pass "complete deterministic paged zone inventory includes delegated child"; else fail "complete deterministic paged zone inventory includes delegated child" "$out"; fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read discovery calls"
if jq -e '[.[]|select(.Operation=="zones_list" and .AccountID=="account-133-a")]|length==3' <<<"$calls" >/dev/null; then pass "zone discovery fetched all three pages"; else fail "zone discovery fetched all three pages" "$calls"; fi
out=$("$CF_CLI_BIN" cloudflare zones --account-id account-133-b --json 2>"$work/filter-err"); code=$?
expect_code "account-filtered zones succeed" 0 "$code" "$out"
if jq -e '(.accounts|length)==1 and (.zones|length)==2 and all(.zones[];.account_id=="account-133-b")' <<<"$out" >/dev/null; then pass "account filter retains only requested owner"; else fail "account filter retains only requested owner" "$out"; fi

for fault in foreign_account incomplete; do
  payload=$(jq -cn --arg mode "$fault" '{operation:"zones_list",account_id:"account-133-a",page:3,phase:"after",mode:$mode}') || die "build discovery fault"
  curl_local -f -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/faults" >/dev/null || die "inject discovery fault"
  out=$("$CF_CLI_BIN" cloudflare zones --json 2>"$work/fault-err"); code=$?
  expect_code "$fault inventory is refused" 1 "$code" "$out"
  expect_eq "$fault emits no partial JSON" "" "$out"
  expect_contains "$fault reports discovery unavailable" "$(cat "$work/fault-err")" "zone discovery is unavailable"
done
out=$("$CF_CLI_BIN" cloudflare status --json 2>"$work/status-err"); code=$?
expect_code "discovery-only status succeeds" 0 "$code" "$out"
if jq -e '.state=="signed_in" and (.granted|index("zone.read"))!=null and (.granted|index("account-api-tokens.write"))==null and (.granted|index("dns.write"))==null' <<<"$out" >/dev/null; then pass "status shows discovery grants without provisioning permission"; else fail "status shows discovery grants without provisioning permission" "$out"; fi
finish
