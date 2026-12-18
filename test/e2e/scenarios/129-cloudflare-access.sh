#!/bin/bash
# Exercise the Access fixture, the guided Access token and the Access preflight before Kedgr manages Access resources.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

nonce=$(openssl rand -hex 6) || exit 1
[ -n "$nonce" ] || exit 1
owner="$FIXTURE_ID.$nonce"
account="$PROJECT-$ENVN-access-$nonce"
work=$(mktemp -d "$RUN/access.XXXXXX") || exit 1
token_file="$work/token"
auth_file="$work/authorization"
cf_pid="$work/fakecloudflare.pid"
cf_log="$LOG/access-$nonce-cloudflare.log"
fake_started='' agent_changed='' token_set='' deploy_attempted=''
app="acc-$nonce"
service="$PROJECT-$ENVN-$app-main"
hostname="$app.example.com"
guide_script="$work/guide.sh"
guide_steps="$work/guide.json"
guide_err="$work/guide.err"
guide_out="$LOG/tui-access-$nonce"
refusal='Cloudflare Access needs Apps and Policies Edit permission'
unavailable='Cloudflare Access publication is not available in this build'
app_a='' app_b='' policy=''
die() { fail "$1" "${2:-}"; finish; }
fake_state() { curl_local -fsS "http://$addr/_fake/state"; }
api() {
  curl_local -fsS -X "$1" -H "@$auth_file" -H 'Content-Type: application/json' \
    --data-binary "${3:-}" "http://$addr/client/v4/accounts/$account/access/$2"
}
cleanup_fail() { printf '  FAIL cleanup: %s\n' "$1"; code=1; }
cleanup() {
  local code=$? state out
  # Remove the app before the fake stops, so the agent can still read the Cloudflare account it would clean up.
  if [ -n "$deploy_attempted" ]; then
    curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || cleanup_fail 'clear injected Cloudflare faults'
    if ! out=$(adm remove "$app" 2>&1) && [[ "$out" != *'app is not deployed'* ]]; then cleanup_fail 'remove the protected app'; fi
    refuse_existing_fixture_name service "$service" || cleanup_fail 'confirm the protected app service is gone'
  fi
  if [ -n "$fake_started" ]; then
    state=$(fake_state) || { cleanup_fail 'read owned fake account'; state='{}'; }
    if jq -e --arg account "$account" '.account_id == $account' <<<"$state" >/dev/null; then
      if [ -n "$app_a" ]; then api DELETE "apps/$app_a" >/dev/null || cleanup_fail 'delete first application'; fi
      if [ -n "$app_b" ]; then api DELETE "apps/$app_b" >/dev/null || cleanup_fail 'delete second application'; fi
      if [ -n "$policy" ]; then api DELETE "policies/$policy" >/dev/null || cleanup_fail 'delete reusable policy'; fi
    else
      cleanup_fail 'refuse cleanup of a different account'
    fi
    stop_proc "$cf_pid" "$CF_BIN" || cleanup_fail 'stop fake Cloudflare'
  fi
  if [ -n "$token_set" ]; then adm secret rm CF_API_TOKEN >/dev/null || cleanup_fail 'remove fixture token'; fi
  if [ -n "$agent_changed" ]; then
    if ! stop_agent || ! write_agent_config || ! start_agent; then cleanup_fail 'restore agent configuration'; fi
  fi
  rm -f "$token_file" "$auth_file" "$cf_pid" "$guide_script" "$guide_steps" "$guide_err" || cleanup_fail 'remove private fixture files'
  rmdir "$work" || cleanup_fail 'remove fixture directory'
  exit "$code"
}
trap cleanup EXIT

secrets=$(adm secret list --json) || die 'list existing secrets'
jq -e 'type == "array" and all(.[]; .name != "CF_API_TOKEN")' <<<"$secrets" >/dev/null || die 'reserve fixture token name'
openssl rand -hex 32 >"$token_file" || die 'create fake token'
printf 'Authorization: Bearer %s\n' "$(cat "$token_file")" >"$auth_file" || die 'write private authorization header'
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$account" -token-file "$token_file" -zones example.com || die 'spawn fake Cloudflare'
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for 'fake Cloudflare serving line' grep -Eq "$serving" "$cf_log" || die 'start fake Cloudflare'
addr=$(sed -En "s/$serving/\1/p" "$cf_log") || die 'read fake address'
if [ -z "$addr" ] || [ "$(wc -l <<<"$addr")" -ne 1 ]; then die 'expected one fake address'; fi
agent_changed=1
stop_agent || die 'stop agent'
jq --arg url "http://$addr/client/v4" '.cloudflare_api_url = $url' "$RUN/agent.json" >"$RUN/agent.json.new" || die 'configure fake API'
chmod 600 "$RUN/agent.json.new" || die 'set agent config permissions'
mv -f "$RUN/agent.json.new" "$RUN/agent.json" || die 'install agent config'
start_agent || die 'restart agent'
cat <<YML | write_manifest || die 'write protected manifest'
project: $PROJECT
ingress:
  cloudflare:
    account_id: $account
    api_token_secret: CF_API_TOKEN
    image: cloudflare/cloudflared:2026.1.0
    access:
      login: [onetimepin]
      policies:
        family: {emails: [a@example.com]}
apps:
  $app:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        health: {test: ["CMD", "true"], interval: 2s, timeout: 2s, start_period: 1s, retries: 3}
        hostnames: [$hostname]
        access: family
YML

# The terminal guide asks for tunnel, DNS and both Access permissions, and checks the token with reads only.
refuse_existing_fixture_name service "$service" || die 'reserve the protected app service name'
KEDGR_ACCESS_GUIDE_TOKEN=$(cat "$token_file") || die 'read fake token'
export KEDGR_ACCESS_GUIDE_TOKEN
cat >"$guide_script" <<SH || die 'write guide command'
export KEDGR_CLOUDFLARE_API_URL='http://$addr/client/v4'
exec '$BIN' secret set CF_API_TOKEN -e '$ENVN' --config '$RUN/admin.json' --manifest-dir '$MAN' 2> >(tee '$guide_err' >&2)
SH
cat >"$guide_steps" <<JSON || die 'write guide steps'
[
 {"wait_text":"Value of CF_API_TOKEN (hidden", "timeout":"30s"},
 {"type":"$KEDGR_ACCESS_GUIDE_TOKEN"}, {"keys":["enter"]},
 {"wait_text":"checked: the token can read Cloudflare Access", "timeout":"30s"},
 {"snapshot":"checked"}, {"expect_exit":0}
]
JSON
out=$("$TUI_BIN" --command "bash $guide_script" --size 200x40 --script "$guide_steps" --out "$guide_out" --timeout 90s --redact-env KEDGR_ADMIN_TOKEN 2>&1); code=$?
rm -f "$guide_steps" || die 'remove guide steps'
token_set=1
expect_code 'guided token entry' 0 "$code" "$out"
if grep -rqF -e "$KEDGR_ACCESS_GUIDE_TOKEN" "$guide_out" "$guide_err"; then
  fail 'guide artifacts contain no token' 'the token appeared in a driver artifact or the guide output'
else
  pass 'guide artifacts contain no token'
fi
unset KEDGR_ACCESS_GUIDE_TOKEN
link=$(grep -E '^  https://dash\.cloudflare\.com/' "$guide_err") || die 'guide prints the token link' "$(cat "$guide_err")"
keys=$(sed -En 's/.*[?&]permissionGroupKeys=([^&]*).*/\1/p' <<<"$link") || die 'read permission keys'
keys=${keys//+/ }
keys=$(printf '%b' "${keys//%/\\x}") || die 'decode permission keys'
jq -e --arg tunnel c07321b023e944ff818fec44d8203567 '[.[] | [.key, .type]] == [[$tunnel,"edit"],["dns","edit"],["access","edit"],["access_acct","edit"]]' <<<"$keys" >/dev/null ||
  die 'link asks for tunnel, DNS and both Access permissions' "$keys"
pass 'link asks for tunnel, DNS and both Access permissions'
secrets=$(adm secret list --json) || die 'list secrets after the guide'
jq -e 'any(.[]; .name == "CF_API_TOKEN")' <<<"$secrets" >/dev/null || die 'the guide stores the checked token' "$secrets"
pass 'the guide stores the checked token'
guide=$(cat "$guide_err") || die 'read guide output'
expect_contains 'guide explains Access applications' "$guide" 'Access: Apps and Policies lets Kedgr manage'
expect_contains 'guide explains the Access organization' "$guide" 'Access: Organizations, Identity Providers, and Groups lets it read the Zero Trust team name'
state=$(fake_state) || die 'read initial fake state'
jq -e --arg account "$account" '.account_id == $account and .access_apps == {} and .access_policies == {} and .identity_providers == {} and .writes == []' <<<"$state" >/dev/null || die 'reserve empty owned fixture'

out=$(api POST identity_providers '{"name":"OTP","type":"onetimepin","config":{}}') || die 'create OTP provider'
provider=$(jq -er '.result.id | select(length > 0)' <<<"$out") || die 'read provider ID'
payload=$(jq -nc --arg name "$owner" '{name:$name,decision:"allow",include:[{email:{email:"a@example.com"}}]}') || die 'encode policy'
out=$(api POST policies "$payload") || die 'create reusable policy'
policy=$(jq -er '.result | select(.reusable == true) | .id | select(length > 0)' <<<"$out") || die 'read reusable policy ID'
create_app() {
  local payload
  payload=$(jq -nc --arg name "$owner" --arg host "$1" --arg provider "$provider" --arg policy "$policy" \
    '{name:$name,type:"self_hosted",destinations:[{type:"public",uri:$host}],allowed_idps:[$provider],auto_redirect_to_identity:true,session_duration:"168h",policies:[{id:$policy,precedence:1}]}') || return 1
  api POST apps "$payload" | jq -er '.result.id | select(length > 0)'
}
app_a=$(create_app "$PROJECT-$ENVN-a-$nonce.example.com") || die 'create first app'
app_b=$(create_app "$PROJECT-$ENVN-b-$nonce.example.com") || die 'create second app'
[ "$app_a" != "$app_b" ] || die 'distinct application IDs'
deleted="$app_a"
curl_local -fsS -X DELETE "http://$addr/_fake/access/apps/$deleted" >/dev/null || die 'delete exactly one app through control plane'
app_a=''
state=$(fake_state) || die 'read remaining inventory'
jq -e --arg a "$deleted" --arg b "$app_b" --arg provider "$provider" --arg policy "$policy" --arg account "$account" '
  (.access_apps | keys == [$b]) and .access_apps[$a] == null and
  .access_apps[$b].policies[0].id == $policy and
  ([.writes[].kind] == ["idp_create","policy_create","app_create","app_create"]) and
  ([.writes[].target] == [$provider,$policy,$a,$b]) and
  ([.writes[].seq] == [1,2,3,4]) and
  all(.writes[]; .method == "POST" and (.path | startswith("/accounts/"+$account+"/access/")))' \
  <<<"$state" >/dev/null || die 'exact remaining app and ordered writes'
pass 'control plane deletes one application and preserves ordered API writes'
api DELETE "apps/$app_b" >/dev/null || die 'clean up remaining app'
app_b=''
api DELETE "policies/$policy" >/dev/null || die 'clean up reusable policy'
policy=''
state=$(fake_state) || die 'read cleaned inventory'
jq -e '.access_apps == {} and .access_policies == {} and ([.writes[].kind][-2:] == ["app_delete","policy_delete"])' <<<"$state" >/dev/null || die 'fixture cleanup empties applications and policies'
pass 'Access fixture cleanup removes only its created resources'

# A protected hostname deployed before ingress apply is held, as a public one is.
deploy_attempted=1
code=0
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || code=$?
expect_code 'protected deploy before ingress apply exits 0' 0 "$code" "$out"
expect_contains 'protected deploy succeeds' "$out" 'state: succeeded'
expect_contains 'protected deploy holds the hostname' "$out" 'role main: hostnames not published: managed ingress is not applied; run ingress apply'

# changes STATE prints the Cloudflare changes other than refused requests, and the tunnel and DNS counters.
changes() { jq -c '{writes: [.writes[] | select(.kind != "injected_failure")], tunnels, config_puts, record_writes}' <<<"$1"; }
state=$(fake_state) || die 'read fake state before ingress apply'
before=$(changes "$state") || die 'summarize fake state before ingress apply'
jq -e '.tunnels == [] and .config_puts == 0 and .record_writes == 0' <<<"$before" >/dev/null || die 'no tunnel, configuration or DNS before ingress apply' "$before"
fault() {
  curl_local -fsS -X POST -H 'Content-Type: application/json' \
    --data-binary "$(jq -nc --arg method "$1" --arg prefix "/accounts/$account/access/$2" '{method:$method,prefix:$prefix,status:403}')" \
    "http://$addr/_fake/fail" >/dev/null
}
# apply_refused NAME REASON: ingress apply fails with REASON and Cloudflare is unchanged.
apply_refused() {
  local code=0 out state after
  out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || code=$?
  if [ "$code" -eq 0 ]; then fail "$1 refuses ingress apply" "$out"; else pass "$1 refuses ingress apply"; fi
  expect_contains "$1 names its reason" "$out" "$2"
  state=$(fake_state) || { fail "$1 reads fake state"; return; }
  after=$(changes "$state") || { fail "$1 summarizes fake state"; return; }
  expect_eq "$1 leaves the tunnel, configuration, DNS and Access unchanged" "$before" "$after"
}

# A refused Access read stops ingress apply before the tunnel, its configuration or DNS change.
fault GET policies || die 'inject a refused Access policy read'
apply_refused 'refused Access read' "$refusal"
state=$(fake_state) || die 'read injected failures'
jq -e --arg path "/accounts/$account/access/policies" 'any(.writes[]; .kind == "injected_failure" and .method == "GET" and .path == $path)' <<<"$state" >/dev/null ||
  die 'the agent asked for the Access policies' "$state"
pass 'the agent asked for the Access policies'

# With the fault cleared the reads pass, and this build refuses protected publication before any write.
curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || die 'clear the refused read'
apply_refused 'passing Access preflight' "$unavailable"

# A refused Access policy write cannot be reached until this build publishes Access, so nothing is written.
fault POST policies || die 'inject a refused Access policy write'
apply_refused 'refused Access policy write' "$unavailable"
curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || die 'clear the refused write'
status=$(adm ingress status --json) || die 'read ingress status'
jq -e '.configured == false' <<<"$status" >/dev/null || die 'ingress stays unconfigured' "$status"
pass 'ingress stays unconfigured'
finish
