#!/bin/bash
# Exercise the Access fixture before Kedgr learns to manage Access resources.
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
fake_started='' agent_changed='' token_set=''
app_a='' app_b='' policy=''
die() { fail "$1" "${2:-}"; finish; }
fake_state() { curl_local -fsS "http://$addr/_fake/state"; }
api() {
  curl_local -fsS -X "$1" -H "@$auth_file" -H 'Content-Type: application/json' \
    --data-binary "${3:-}" "http://$addr/client/v4/accounts/$account/access/$2"
}
cleanup_fail() { printf '  FAIL cleanup: %s\n' "$1"; code=1; }
cleanup() {
  local code=$? state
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
  rm -f "$token_file" "$auth_file" "$cf_pid" || cleanup_fail 'remove private fixture files'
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
cat <<YML | write_manifest || die 'write token setup manifest'
project: $PROJECT
ingress:
  cloudflare:
    account_id: $account
    api_token_secret: CF_API_TOKEN
    image: cloudflare/cloudflared:2026.1.0
apps:
  fixture:
    kind: image
    image: $REG/e2e/web
    roles:
      main: {port: 80}
YML
out=$(adm secret set CF_API_TOKEN --manifest-dir "$MAN" <"$token_file" 2>&1) || die 'store fake token' "$out"
token_set=1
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
finish
