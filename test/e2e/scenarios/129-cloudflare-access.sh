#!/bin/bash
# Exercise the Access fixture, the guided Access token, the Access preflight and protected publication: Access objects
# before the guarded tunnel rule and DNS, membership revocation, rollback, takeover and denied writes.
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
fake_started='' agent_changed='' token_set='' deploy_attempted='' image_imported='' apply_attempted='' apps_reserved=''
app="acc-$nonce"
service="$PROJECT-$ENVN-$app-main"
hostname="$app.example.com"
late="late-$nonce"
late_service="$PROJECT-$ENVN-$late-main"
late_host="$late.example.com"
late_host2="$late-two.example.com"
take_host="take-$nonce.example.com"
comp="comp-$nonce"
comp_project="$PROJECT-$ENVN-$comp"
comp_host="$comp.example.com"
sib_host="$comp-public.example.com"
client="$PROJECT-$ENVN-access-client-$nonce"
connector="$PROJECT-$ENVN-ingress-connector"
repo="$REG/$PROJECT-$ENVN-ingress-$nonce/cloudflared"
tag="$repo:fake"
scope="kedgr:$PROJECT/$ENVN"
guide_script="$work/guide.sh"
guide_steps="$work/guide.json"
guide_err="$work/guide.err"
guide_out="$LOG/tui-access-$nonce"
refusal='Cloudflare Access needs Apps and Policies Edit permission'
app_a='' app_b='' policy=''
# The manifest's family policy and the hostnames of the late app, which is absent while late_hosts is empty.
family='{emails: [a@example.com, b@example.com], email_domains: [example.org]}'
late_hosts=''
# protected_line protects the environment; app_access and comp_access protect the image hostname and the first Compose hostname.
protected_line=''
app_access='        access: family'
comp_access=', access: family'
pinned=''
die() { fail "$1" "${2:-}"; finish; }
fake_state() { curl_local -fsS "http://$addr/_fake/state"; }
api() {
  curl_local -fsS -X "$1" -H "@$auth_file" -H 'Content-Type: application/json' \
    --data-binary "${3:-}" "http://$addr/client/v4/accounts/$account/access/$2"
}
# A listing with warnings cannot prove absence.
listing() {
  local out
  if ! out=$("$@" 2>"$work/listing.err") || [ -s "$work/listing.err" ]; then
    cat "$work/listing.err" >&2
    return 1
  fi
  printf '%s\n' "$out"
}
connector_tasks_gone() {
  local inventory
  inventory=$(container_image_inventory) &&
    jq -e --arg image "$1" 'all(.[]; .ImageID != $image)' <<<"$inventory" >/dev/null
}

manifest() {
  [ -z "$protected_line" ] || printf '%s\n' "$protected_line" || return 1
  cat <<YML || return 1
project: $PROJECT
network: $NETWORK
ingress:
  cloudflare:
    account_id: $account
    api_token_secret: CF_API_TOKEN
    image: $pinned
    access:
      login: [onetimepin]
      policies:
        family: $family
apps:
  $app:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        health: {test: ["CMD", "true"], interval: 2s, timeout: 2s, start_period: 1s, retries: 3}
        hostnames: [$hostname]
$app_access
  $comp:
    kind: compose
    file: $comp.yml
    deploy: {verify: false}
    hostnames:
      - {hostname: $comp_host, service: web, port: 80$comp_access}
      - {hostname: $sib_host, service: web, port: 80}
YML
  [ -n "$late_hosts" ] || return 0
  cat <<YML
  $late:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        health: {test: ["CMD", "true"], interval: 2s, timeout: 2s, start_period: 1s, retries: 3}
        hostnames: [$late_hosts]
        access: family
YML
}

cleanup_fail() { printf '  FAIL cleanup: %s\n' "$1"; [ -z "${2:-}" ] || detail_block "$2"; code=1; }
cleanup() {
  local code=$? state out image name ids
  local -a owned_ids
  # Remove the apps before the fake stops, so the agent can still unpublish their routes.
  if [ -n "$fake_started" ]; then
    curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || cleanup_fail 'clear injected Cloudflare faults'
  fi
  if [ -n "$deploy_attempted" ]; then
    for name in "$app" "$late"; do
      if ! out=$(adm remove "$name" 2>&1) && [[ "$out" != *'app is not deployed'* ]]; then cleanup_fail "remove $name" "$out"; fi
    done
    refuse_existing_fixture_name service "$service" || cleanup_fail 'confirm the protected app service is gone'
    refuse_existing_fixture_name service "$late_service" || cleanup_fail 'confirm the late app service is gone'
  fi
  if [ -n "$apps_reserved" ]; then
    if ! ids=$(listing d ps -aq --filter "label=com.docker.compose.project=$comp_project"); then
      cleanup_fail 'list the Compose app for ownership'
    else
      owned_ids=()
      [ -z "$ids" ] || mapfile -t owned_ids <<<"$ids"
      # This marker was installed with the Compose file, before any deployment.
      if [ "${#owned_ids[@]}" -gt 0 ] && { ! out=$(d inspect "${owned_ids[@]}") || ! jq -e --arg owner "$owner" \
        'all(.[]; .Config.Labels["kedgr.e2e.access"] == $owner)' <<<"$out" >/dev/null; }; then
        cleanup_fail 'refuse to remove unowned Compose containers'
      elif ! out=$(adm remove "$comp" 2>&1) && [[ "$out" != *'app is not deployed'* ]]; then
        cleanup_fail 'remove the Compose app' "$out"
      fi
    fi
    ids=$(listing d ps -aq --filter "label=com.docker.compose.project=$comp_project") || cleanup_fail 'list remaining Compose containers'
    [ -z "${ids:-}" ] || cleanup_fail 'Compose containers remain' "$ids"
    refuse_existing_fixture_name network "${comp_project}_default" || cleanup_fail 'Compose network remains'
  fi
  if [ -n "$apply_attempted" ]; then
    # Removing managed ingress removes the connector. Kedgr keeps its Access records until Access cleanup exists, so
    # the removal ends with the ingress state refusal after the connector is gone.
    if ! base_manifest | write_manifest; then
      cleanup_fail 'write the manifest without ingress'
    elif ! out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) && [[ "$out" != *'ingress state recording failed'* ]]; then
      cleanup_fail 'remove managed ingress' "$out"
    fi
    refuse_existing_fixture_name service "$connector" || cleanup_fail 'confirm the connector service is gone'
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
  if [ -n "$image_imported" ]; then
    if out=$(d image inspect "$tag") && image=$(jq -er --arg owner "$owner" '.[0] | select(.Config.Labels["kedgr.e2e.ingress"] == $owner) | .Id' <<<"$out"); then
      if wait_for 'connector task containers removed' connector_tasks_gone "$image"; then
        d image rm "$tag" >/dev/null || cleanup_fail 'remove owned connector image tag'
      else cleanup_fail 'wait for connector task containers'; fi
    else cleanup_fail 'confirm connector image ownership'; fi
  fi
  rm -f "$token_file" "$auth_file" "$cf_pid" "$guide_script" "$guide_steps" "$guide_err" "$work/listing.err" \
    "$work/connector.tar" "$work/stage/usr/local/bin/cloudflared" || cleanup_fail 'remove private fixture files'
  if [ -d "$work/stage" ]; then
    rmdir "$work/stage/usr/local/bin" "$work/stage/usr/local" "$work/stage/usr" "$work/stage" || cleanup_fail 'remove staging directories'
  fi
  rmdir "$work" || cleanup_fail 'remove fixture directory'
  exit "$code"
}
trap cleanup EXIT

# Reserve every fixed or derived name before granting cleanup ownership.
for name in "$service" "$late_service" "$connector"; do
  refuse_existing_fixture_name service "$name" || die 'reserve a service name' "$name"
done
containers=$(listing d ps -a --format '{{.Names}}') || die 'list existing containers'
for name in "$comp_project-web-1" "$client"; do
  if grep -Fxq -- "$name" <<<"$containers"; then die 'refuse occupied fixture container' "$name"; fi
done
ids=$(listing d ps -aq --filter "label=com.docker.compose.project=$comp_project") || die 'list the Compose project'
[ -z "$ids" ] || die 'refuse occupied Compose project' "$ids"
refuse_existing_fixture_name network "${comp_project}_default" || die 'reserve the Compose network'
apps_reserved=1
images=$(listing d images --format '{{.Repository}}:{{.Tag}}') || die 'list existing images'
if grep -Fxq -- "$tag" <<<"$images"; then die 'reserve connector image tag'; fi
secrets=$(adm secret list --json) || die 'list existing secrets'
jq -e 'type == "array" and all(.[]; .name != "CF_API_TOKEN" and .name != "TUNNEL_TOKEN")' <<<"$secrets" >/dev/null || die 'reserve fixture token names'

mkdir -p "$work/stage/usr/local/bin" || die 'make connector staging directory'
install -m 755 "$CFD_BIN" "$work/stage/usr/local/bin/cloudflared" || die 'stage connector'
tar -C "$work/stage" -cf "$work/connector.tar" usr/local/bin/cloudflared || die 'archive connector'
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.ingress=$owner" "$work/connector.tar" "$tag" >/dev/null || die 'import connector'
image_imported=1
d push "$tag" >"$LOG/access-connector-push.log" || die 'push connector'
pinned=$(d image inspect "$tag" | jq -er --arg prefix "$repo@sha256:" '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die 'pin connector digest'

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
manifest | write_manifest || die 'write protected manifest'
cat >"$MAN/$comp.yml" <<YML || die 'write the Compose file'
services:
  web:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    command:
      - /bin/sh
      - -ec
      - printf '%s\\n' $comp > /usr/share/nginx/html/index.html && exec nginx -g 'daemon off;'
    labels: {kedgr.e2e.access: "$owner"}
    networks: [env]
networks:
  env:
    external: true
    name: \${KEDGR_NETWORK}
YML

# The terminal guide asks for tunnel, DNS and both Access permissions, and checks the token with reads only.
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
# create_app HOST [NAME [SESSION]] creates an application for HOST under the fixture's provider and policy.
create_app() {
  local payload
  payload=$(jq -nc --arg name "${2:-$owner}" --arg host "$1" --arg provider "$provider" --arg policy "$policy" --arg session "${3:-168h}" \
    '{name:$name,type:"self_hosted",destinations:[{type:"public",uri:$host}],allowed_idps:[$provider],auto_redirect_to_identity:true,session_duration:$session,policies:[{id:$policy,precedence:1}]}') || return 1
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

# 1. An image role and a Compose app deployed before ingress apply hold their hostnames, protected or not.
held='hostnames not published: managed ingress is not applied; run ingress apply'
deploy_attempted=1
code=0
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || code=$?
expect_code 'protected deploy before ingress apply exits 0' 0 "$code" "$out"
expect_contains 'protected deploy succeeds' "$out" 'state: succeeded'
expect_contains 'protected deploy holds the hostname' "$out" "role main: $held"
code=0
out=$(adm deploy "$comp" --manifest-dir "$MAN" 2>&1) || code=$?
expect_code 'Compose deploy before ingress apply exits 0' 0 "$code" "$out"
expect_contains 'Compose deploy succeeds' "$out" 'state: succeeded'
expect_contains 'Compose deploy holds its hostnames' "$out" "role web: $held"
[ "$E2E_FAILS" -eq 0 ] || finish

# changes STATE prints the Cloudflare changes other than refused requests, and the tunnel and DNS counters.
changes() { jq -c '{writes: [.writes[] | select(.kind != "injected_failure")], tunnels, config_puts, record_writes}' <<<"$1"; }
state=$(fake_state) || die 'read fake state before ingress apply'
before=$(changes "$state") || die 'summarize fake state before ingress apply'
jq -e '.tunnels == [] and .config_puts == 0 and .record_writes == 0' <<<"$before" >/dev/null || die 'no tunnel, configuration or DNS before ingress apply' "$before"
# fault METHOD PATH STATUS makes the fake refuse requests under the account's Access PATH.
fault() {
  curl_local -fsS -X POST -H 'Content-Type: application/json' \
    --data-binary "$(jq -nc --arg method "$1" --arg prefix "/accounts/$account/access/$2" --argjson status "$3" '{method:$method,prefix:$prefix,status:$status}')" \
    "http://$addr/_fake/fail" >/dev/null
}
clear_faults() { curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null; }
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
fault GET policies 403 || die 'inject a refused Access policy read'
apply_refused 'refused Access read' "$refusal"
state=$(fake_state) || die 'read injected failures'
jq -e --arg path "/accounts/$account/access/policies" 'any(.writes[]; .kind == "injected_failure" and .method == "GET" and .path == $path)' <<<"$state" >/dev/null ||
  die 'the agent asked for the Access policies' "$state"
pass 'the agent asked for the Access policies'
clear_faults || die 'clear the refused read'

# A refused policy creation stops ingress apply before the tunnel configuration and DNS change.
n=$(fake_state | jq '.writes | length') || die 'count writes'
apply_attempted=1
fault POST policies 403 || die 'inject a refused policy creation'
code=0
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'refused policy creation fails ingress apply' "$out"; else pass 'refused policy creation fails ingress apply'; fi
expect_contains 'refused policy creation names its reason' "$out" "$refusal"
state=$(fake_state) || die 'read fake state after the refused policy creation'
jq -e --argjson n "$n" --arg path "/accounts/$account/access/policies" --arg idp "$provider" '
  # The login method the fixture checks above is reused, so the policy is the first Access write.
  [.writes[$n:][].kind] == ["tunnel_create","injected_failure"] and (.identity_providers | keys == [$idp]) and
  (.writes[-1] | .method == "POST" and .path == $path) and
  .config_puts == 0 and .record_writes == 0 and .access_policies == {} and .access_apps == {}' <<<"$state" >/dev/null ||
  die 'the refused policy POST leaves the tunnel configuration, DNS and applications unchanged' "$state"
pass 'the refused policy POST leaves the tunnel configuration, DNS and applications unchanged'
clear_faults || die 'clear the refused policy creation'
n=$(jq '.writes | length' <<<"$state") || die 'count writes'

# 2. With the fault cleared, the retry creates the policy and applications before the guarded rules and DNS.
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'retry ingress apply' "$out"
state=$(fake_state) || die 'read fake state after ingress apply'
jq -e --argjson n "$n" '[.writes[$n:][].kind] == ["policy_create","app_create","app_create","config_put","record_create","record_create","record_create"]' <<<"$state" >/dev/null ||
  die 'ingress apply writes the policy and applications before the configuration and DNS' "$(jq -c '[.writes[].kind]' <<<"$state")"
pass 'ingress apply writes the policy and applications before the configuration and DNS'
idp=$(jq -er '[.identity_providers[]] | select(length == 1) | .[0] | select(.type == "onetimepin") | .id' <<<"$state") || die 'one one-time PIN login' "$state"
family_id=$(jq -er --arg name "$scope:policy:family" '[.access_policies[] | select(.name == $name)] | select(length == 1) | .[0].id' <<<"$state") || die 'one family policy' "$state"
# protected STATE HOST SESSION: HOST has Kedgr's application with the one-time PIN login only, SESSION and the family
# policy, and its one tunnel rule requires that application's audience.
protected() {
  jq -e --arg host "$2" --arg name "$scope:app:$2" --arg idp "$idp" --arg policy "$family_id" --arg session "$3" '
    [.access_apps[] | select(.destinations == [{type:"public",uri:$host}])] as $apps |
    [.configs[.tunnels[0].id].ingress[] | select(.hostname == $host)] as $rules |
    ($apps | length == 1) and ($rules | length == 1) and
    ($apps[0] | .name == $name and .type == "self_hosted" and .allowed_idps == [$idp] and .auto_redirect_to_identity == true and
      .session_duration == $session and .policies == [{id:$policy,precedence:1}]) and
    $rules[0].originRequest.access == {required:true, teamName:"fixture", audTag:[$apps[0].aud]}' <<<"$1" >/dev/null
}
app_id() { jq -er --arg host "$2" '[.access_apps[] | select(.destinations[0].uri == $host)] | select(length == 1) | .[0].id' <<<"$1"; }
for host in "$hostname" "$comp_host"; do
  protected "$state" "$host" 168h || die "$host is guarded by its one-time PIN application" "$state"
  pass "$host is guarded by its one-time PIN application"
done
jq -e --arg host "$sib_host" '
  ([.configs[.tunnels[0].id].ingress[] | select(.hostname == $host)] | length == 1 and (.[0].originRequest.access == null)) and
  all(.access_apps[]; .destinations[0].uri != $host)' <<<"$state" >/dev/null || die 'the public sibling stays unguarded' "$state"
pass 'the public sibling stays unguarded'
jq -e --arg policy "$family_id" '.access_policies[$policy].include == [{email:{email:"a@example.com"}},{email:{email:"b@example.com"}},{email_domain:{domain:"example.org"}}]' <<<"$state" >/dev/null ||
  die 'the family policy has the declared members' "$state"
pass 'the family policy has the declared members'
jq -e '[.records["example.com"][] | select(.type == "CNAME" and .proxied == true)] | length == 3' <<<"$state" >/dev/null || die 'three proxied CNAME records' "$state"
pass 'three proxied CNAME records'

# 3. A protected hostname deployed after ingress apply gets its application before its rule and DNS; a repeat writes nothing.
late_hosts="$late_host"
manifest | write_manifest || die 'add the late app'
n=$(fake_state | jq '.writes | length') || die 'count writes'
out=$(adm deploy "$late" --version v1 --manifest-dir "$MAN" 2>&1) || die 'deploy the late app' "$out"
state=$(fake_state) || die 'read fake state after the late deploy'
jq -e --argjson n "$n" '[.writes[$n:][].kind] == ["app_create","config_put","record_create"]' <<<"$state" >/dev/null ||
  die 'the late deploy creates its application before its rule and DNS' "$(jq -c '[.writes[].kind]' <<<"$state")"
protected "$state" "$late_host" 168h || die 'the late hostname is guarded' "$state"
pass 'the late deploy creates its application before its rule and DNS'
n=$(jq '.writes | length' <<<"$state")
out=$(adm deploy "$late" --version v1 --manifest-dir "$MAN" 2>&1) || die 'repeat the late deploy' "$out"
state=$(fake_state) || die 'read fake state after the repeat'
expect_eq 'a repeated deploy writes nothing to Cloudflare' '[]' "$(jq -c --argjson n "$n" '[.writes[$n:][].kind]' <<<"$state")"

# 4. A refused application creation keeps the new release and changes no rule or DNS record; a retry publishes.
late_hosts="$late_host, $late_host2"
manifest | write_manifest || die 'add the second late hostname'
config=$(jq -c '.configs[.tunnels[0].id]' <<<"$state") && records=$(jq -c '.records' <<<"$state") || die 'snapshot rules and DNS'
fault POST apps 500 || die 'inject a failed application creation'
code=0
out=$(adm deploy "$late" --version v2 --manifest-dir "$MAN" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'a failed application creation fails the deploy' "$out"; else pass 'a failed application creation fails the deploy'; fi
expect_contains 'the deploy names the Access failure' "$out" 'Cloudflare Access update failed'
state=$(fake_state) || die 'read fake state after the failed creation'
expect_eq 'the failed creation keeps the tunnel rules' "$config" "$(jq -c '.configs[.tunnels[0].id]' <<<"$state")"
expect_eq 'the failed creation keeps the DNS records' "$records" "$(jq -c '.records' <<<"$state")"
spec=$(service_spec "$late_service") || die 'inspect the late service'
expect_eq 'the new release stays applied' "$REG/e2e/web@$WEB_V2_DIGEST" "$(jq -r '.TaskTemplate.ContainerSpec.Image' <<<"$spec")"
clear_faults || die 'clear the failed creation'
n=$(jq '.writes | length' <<<"$state")
out=$(adm deploy "$late" --version v2 --manifest-dir "$MAN" 2>&1) || die 'redeploy after the fault clears' "$out"
state=$(fake_state) || die 'read fake state after the redeploy'
jq -e --argjson n "$n" '[.writes[$n:][].kind] == ["app_create","config_put","record_create"]' <<<"$state" >/dev/null ||
  die 'the redeploy publishes the second hostname' "$(jq -c '[.writes[].kind]' <<<"$state")"
protected "$state" "$late_host2" 168h || die 'the second late hostname is guarded' "$state"
pass 'the redeploy publishes the second hostname'

# revoked STATE N [USERS]: the writes after the first N update the family policy and then revoke every application using it,
# USERS (default 4) of them. A deploy moves its own rules to the front of the tunnel configuration, so a configuration PUT
# may follow.
revoked() {
  jq -e --argjson n "$2" --argjson count "${3:-4}" --arg policy "$family_id" '
    [.access_apps[] | select(.policies[0].id == $policy) | .id] as $users |
    .writes[$n:] as $w | ($users | length) == $count and
    ($w[0] | .kind == "policy_update" and .target == $policy) and
    all($w[1:][]; .kind == "revoke_tokens" or .kind == "config_put") and
    ([$w[1:][] | select(.kind == "revoke_tokens") | .target] | sort) == ($users | sort)' <<<"$1" >/dev/null
}
# 5. Removing a member previews without writes, then a deploy revokes every application using the policy. An ingress
# apply that removes a domain does the same.
family='{emails: [a@example.com], email_domains: [example.org]}'
manifest | write_manifest || die 'remove b from the family policy'
hist=$(adm history "$app" --json) || die 'read history before the preview'
n=$(jq '.writes | length' <<<"$state")
out=$(adm deploy "$app" --version v1 --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview the membership removal' "$out"
expect_eq 'the preview keeps the history' "$hist" "$(adm history "$app" --json)"
expect_eq 'the preview writes nothing' "$n" "$(fake_state | jq '.writes | length')"
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || die 'deploy the membership removal' "$out"
state=$(fake_state) || die 'read fake state after the membership removal'
revoked "$state" "$n" || die 'the deploy revokes every application of the narrowed policy' "$(jq -c '.writes[-6:]' <<<"$state")"
pass 'the deploy revokes every application of the narrowed policy'
family='{emails: [a@example.com]}'
manifest | write_manifest || die 'remove the domain from the family policy'
n=$(jq '.writes | length' <<<"$state")
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply the domain removal' "$out"
state=$(fake_state) || die 'read fake state after the domain removal'
revoked "$state" "$n" || die 'ingress apply revokes every application of the narrowed policy' "$(jq -c '.writes[-6:]' <<<"$state")"
pass 'ingress apply revokes every application of the narrowed policy'

# 6. A rollback after ingress apply narrowed the policy keeps the live policy, even after an agent restart.
family='{emails: [a@example.com, c@example.com]}'
manifest | write_manifest || die 'add c to the family policy'
out=$(adm deploy "$app" --version v2 --manifest-dir "$MAN" 2>&1) || die 'deploy with two addresses' "$out"
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || die 'deploy again with two addresses' "$out"
family='{emails: [a@example.com]}'
manifest | write_manifest || die 'remove c from the family policy'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply the removal of c' "$out"
state=$(fake_state) || die 'read fake state before rollback'
policy_before=$(jq -c --arg policy "$family_id" '.access_policies[$policy] | {id: .id, include: .include}' <<<"$state")
expect_eq 'ingress apply removed c' "{\"id\":\"$family_id\",\"include\":[{\"email\":{\"email\":\"a@example.com\"}}]}" "$policy_before"
stop_agent || die 'stop the agent before rollback'
start_agent || die 'restart the agent before rollback'
n=$(jq '.writes | length' <<<"$state")
out=$(adm rollback "$app" 2>&1) || die 'roll back the protected app' "$out"
expect_contains 'rollback succeeds' "$out" 'state: succeeded'
spec=$(service_spec "$service") || die 'inspect the rolled back service'
expect_eq 'rollback returns to the previous release' "$REG/e2e/web@$WEB_V2_DIGEST" "$(jq -r '.TaskTemplate.ContainerSpec.Image' <<<"$spec")"
state=$(fake_state) || die 'read fake state after rollback'
expect_eq 'rollback writes nothing to Cloudflare' '[]' "$(jq -c --argjson n "$n" '[.writes[$n:][].kind]' <<<"$state")"
expect_eq 'rollback keeps the live policy' "$policy_before" "$(jq -c --arg policy "$family_id" '.access_policies[$policy] | {id: .id, include: .include}' <<<"$state")"
protected "$state" "$hostname" 168h || die 'the rolled back hostname stays guarded' "$state"

# 7. A differing unmarked application refuses ordinary publication. An admin replacement takes over the same ID.
payload=$(jq -nc --arg name "manual-$nonce" '{name:$name,decision:"allow",include:[{email:{email:"c@example.com"}}]}') || die 'encode manual policy'
out=$(api POST policies "$payload") || die 'create the manual policy'
policy=$(jq -er '.result.id | select(length > 0)' <<<"$out") || die 'read manual policy ID'
take_id=$(create_app "$take_host" "manual-$nonce" 24h) || die 'create the manual application'
state=$(fake_state) || die 'read fake state after seeding'
manual_policy=$(jq -c --arg policy "$policy" '.access_policies[$policy]' <<<"$state")
late_hosts="$late_host, $late_host2, $take_host"
manifest | write_manifest || die 'add the taken over hostname'
n=$(jq '.writes | length' <<<"$state")
out=$(adm deploy "$late" --version v2 --dry-run --manifest-dir "$MAN" 2>&1) || true
expect_contains 'the preview names the conflicting application' "$out" "Access application for $take_host is used by another configuration"
code=0
out=$(adm deploy "$late" --version v2 --manifest-dir "$MAN" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'ordinary publication refuses the unmarked application' "$out"; else pass 'ordinary publication refuses the unmarked application'; fi
expect_contains 'the refusal is a hostname conflict' "$out" 'error: ingress hostname conflict'
expect_eq 'the refusal writes nothing' "$n" "$(fake_state | jq '.writes | length')"
# An admin replacement preview names the hostname and the takeover, and writes nothing.
out=$(adm deploy "$late" --version v2 --replace-existing --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview the takeover' "$out"
expect_contains 'the replacement preview explains the takeover' "$out" \
  "$take_host: Kedgr will take over the existing Access application, update it in place, mark it as Kedgr's and delete it when the hostname is removed"
expect_eq 'the replacement preview writes nothing' "$n" "$(fake_state | jq '.writes | length')"
out=$(adm deploy "$late" --version v2 --replace-existing --manifest-dir "$MAN" 2>&1) || die 'take over the application' "$out"
state=$(fake_state) || die 'read fake state after the takeover'
jq -e --argjson n "$n" --arg app "$take_id" --arg policy "$policy" '
  .writes[$n:] as $w |
  any($w[]; .kind == "app_update" and .target == $app) and all($w[]; .kind != "app_delete" and .kind != "app_create" and .target != $policy)' <<<"$state" >/dev/null ||
  die 'the takeover updates the same application and leaves the manual policy alone' "$(jq -c --argjson n "$n" '.writes[$n:]' <<<"$state")"
pass 'the takeover updates the same application and leaves the manual policy alone'
protected "$state" "$take_host" 168h || die 'the taken over application carries the mark and the family policy' "$state"
expect_eq 'the taken over application keeps its ID' "$take_id" "$(app_id "$state" "$take_host")"
expect_eq 'the manual policy is unchanged' "$manual_policy" "$(jq -c --arg policy "$policy" '.access_policies[$policy]' <<<"$state")"

# 8. The connector's network reaches the protected image and Compose origins. This cannot prove Cloudflare login.
conn_id=$(listing d ps -q --filter "label=com.docker.swarm.service.name=$connector" --filter status=running) || die 'find connector task'
if [ -z "$conn_id" ] || [ "$(wc -l <<<"$conn_id")" -ne 1 ]; then die 'expected one running connector'; fi
d exec "$conn_id" cloudflared tunnel --metrics 127.0.0.1:20241 ready || die 'connector is not ready'
for host in "$hostname" "$comp_host"; do
  url=$(jq -er --arg host "$host" '[.configs[.tunnels[0].id].ingress[] | select(.hostname == $host) | .service] | select(length == 1) | .[0]' <<<"$state") || die 'read the stored route' "$host"
  reach() { d run --rm --name "$client" --label "kedgr.e2e.access=$owner" --network "container:$conn_id" "$REG/e2e/web@$WEB_V1_DIGEST" wget -qO- "$url"; }
  wait_for "$url from the connector namespace" reach >/dev/null || die 'the connector reaches the origin' "$url"
  pass "the connector reaches $url"
done
body=$(reach) || die 'read the Compose origin body'
expect_eq 'the Compose route reaches the Compose app' "$comp" "$body"

# 9. On a protected environment every preview shows each hostname's Access decision before anything changes.
history_all() { local a; for a in "$app" "$comp" "$late"; do adm history "$a" --json || return 1; done; }
cloudflare_all() { fake_state | jq -cS '{writes, access_apps, access_policies, identity_providers, configs, records, tunnels}'; }
# unchanged LABEL HIST CF: the history of the three apps and the Cloudflare objects and writes are still HIST and CF.
unchanged() {
  expect_eq "$1 keep the history" "$2" "$(history_all)"
  expect_eq "$1 leave Cloudflare unchanged" "$3" "$(cloudflare_all)"
}
# decision JSON HOST: the Access decisions for HOST in a JSON preview.
decision() { jq -r --arg host "$2" '[.. | objects | select(.hostname? == $host and has("access")) | .access] | unique | .[]' <<<"$1"; }
held_id() { sed -n 's/^held for approval: \([^ ]*\) .*/\1/p' <<<"$1" | head -n 1; }
# note TEXT keeps TEXT in the scenario log for review.
note() { printf '%s\n' "$1" >>"$LOG/access-previews.log"; }
# audit_mark: the newest audit entry. accepted_since MARK: the number of operations admitted after MARK. The agent lists the
# newest 100 entries, so counting all of them would stop growing.
audit_mark() { adm audit --json | jq -ce '.[0]'; }
accepted_since() {
  adm audit --json | jq -e --argjson mark "$1" '(indices([$mark]) | select(length == 1) | .[0]) as $i | .[0:$i] | [.[] | select(.outcome == "accepted") | .operation_id] | unique | length'
}
protected_line='protected: true'
family='{emails: [a@example.com, c@example.com]}'
manifest | write_manifest || die 'protect the environment'
out=$(adm deploy "$app" --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1) || die 'protect the environment with a digest deploy' "$out"

# 9.1 Removing access from the image hostname and one Compose entry warns in every preview and in held requests.
app_access='' comp_access=''
manifest | write_manifest || die 'make the image hostname and one Compose hostname public'
public="$hostname becomes public; Kedgr removes the route's Access guard, then deletes its Access application"
comp_public="$comp_host becomes public; Kedgr removes the route's Access guard, then deletes its Access application"
hist=$(history_all) || die 'read history before the previews'
cf=$(cloudflare_all) || die 'read Cloudflare before the previews'
out=$(adm deploy "$app" --version "$WEB_V2_DIGEST" --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview the public image hostname' "$out"
note "$out"
expect_contains 'the dry run warns that the image hostname becomes public' "$out" "$public"
out=$(adm deploy "$app" --version "$WEB_V2_DIGEST" --dry-run --diff --manifest-dir "$MAN" 2>&1) || die 'preview the diff' "$out"
note "$out"
expect_contains 'the diff says the image hostname becomes public' "$out" "$hostname becomes public"
out=$(adm deploy "$app" --version "$WEB_V2_DIGEST" --dry-run --json --manifest-dir "$MAN" 2>&1) || die 'preview as JSON' "$out"
expect_eq 'the JSON preview carries the decision' "$public" "$(decision "$out" "$hostname")"
out=$(adm deploy "$comp" --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview the public Compose hostname' "$out"
note "$out"
expect_contains 'the Compose dry run warns that its hostname becomes public' "$out" "$comp_public"
for target in "$app --version $WEB_V2_DIGEST" "$comp"; do
  code=0
  # shellcheck disable=SC2086 # The target is an app name and its flags.
  out=$(ci deploy $target --manifest-dir "$MAN" 2>&1) || code=$?
  expect_code "the agent's request for ${target%% *} is held" 3 "$code" "$out"
  note "$out"
  id=$(held_id "$out")
  [ -n "$id" ] || die 'the held answer names its approval' "$out"
  if [ "${target%% *}" = "$app" ]; then want=$public; else want=$comp_public; fi
  expect_contains "the held answer for ${target%% *} carries the warning" "$out" "$want"
  expect_contains "approvals show the warning for ${target%% *}" "$(adm approvals 2>&1)" "access   $want"
  expect_eq "the approval plan carries the warning for ${target%% *}" "$want" \
    "$(decision "$(adm approvals --json | jq -c --arg id "$id" '.[] | select(.id == $id) | .plan')" "${want%% *}")"
  adm reject "$id" -m 'the hostname stays protected' >/dev/null || die 'reject the held request' "$id"
done
# A person deploying a tag reads the warning before the confirmation, and declines.
tui_dir="$LOG/tui-access-confirm"
mkdir -p "$tui_dir" || die 'make the confirmation driver directory'
cat >"$tui_dir/script.json" <<'JSON' || die 'write the confirmation steps'
[
 {"wait_text":"Proceed with this deploy? [y/N]", "timeout":"60s"},
 {"snapshot":"prompt"}, {"type":"n"}, {"keys":["enter"]}, {"expect_exit":1, "timeout":"30s"}
]
JSON
code=0
out=$("$TUI_BIN" --command "$BIN deploy $app -e $ENVN --config $RUN/admin.json --version v2 --manifest-dir $MAN" --size 240x60 \
  --script "$tui_dir/script.json" --out "$tui_dir/out" --timeout 90s --redact-env KEDGR_ADMIN_TOKEN 2>&1) || code=$?
expect_code 'the person declines the public change' 0 "$code" "$out"
screen=$(cat "$tui_dir"/out/*prompt*.txt 2>/dev/null)
note "$screen"
expect_contains 'the confirmation follows the warning' "$(sed -n '/Proceed with this deploy?/q;p' <<<"$screen")" "$public"
unchanged 'the previews and held requests' "$hist" "$cf"

# 9.2 The all-app preview shows each app's warning and the re-login notices of a narrowed policy.
family='{emails: [a@example.com]}'
manifest | write_manifest || die 'narrow the family policy'
relogin=': users will log in again after the access policy changes'
out=$(adm deploy --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview every app' "$out"
note "$out"
# section APP: the part of the all-app preview about APP.
section() { awk -v head="==> deploy $1" 'index($0, head) == 1 {on = 1; next} /^==> deploy / {on = 0} on' <<<"$out"; }
expect_contains 'the image app warns that its hostname becomes public' "$(section "$app")" "$public"
expect_contains 'the Compose app warns that its hostname becomes public' "$(section "$comp")" "$comp_public"
expect_contains 'the late app names the policy change' "$(section "$late")" 'access policy family changes for every hostname that uses it'
expect_contains 'the late app names its re-login' "$(section "$late")" "$late_host$relogin"
unchanged 'the all-app preview' "$hist" "$cf"

# 9.3 A held narrowing approved unchanged runs once.
app_access='        access: family' comp_access=', access: family'
manifest | write_manifest || die 'protect the hostnames again'
code=0
out=$(ci deploy "$late" --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1) || code=$?
expect_code "the agent's narrowing is held" 3 "$code" "$out"
note "$out"
expect_contains 'the held narrowing names the re-login' "$out" "$late_host$relogin"
id=$(held_id "$out")
[ -n "$id" ] || die 'the held narrowing names its approval' "$out"
mark=$(audit_mark) || die 'read the newest audit entry'
n=$(fake_state | jq '.writes | length') || die 'count writes'
out=$(adm approve "$id" 2>&1) || die 'approve the unchanged narrowing' "$out"
note "$out"
state=$(fake_state) || die 'read fake state after the approval'
revoked "$state" "$n" 5 || die 'the approved narrowing revokes every application of the policy' "$(jq -c --argjson n "$n" '.writes[$n:]' <<<"$state")"
pass 'the approved narrowing revokes every application of the policy'
expect_eq 'the approved request ran once' 1 "$(accepted_since "$mark")"
code=0
out=$(adm approve "$id" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'a second approval runs nothing' "$out"; else pass 'a second approval runs nothing'; fi
expect_eq 'the request still ran once' 1 "$(accepted_since "$mark")"

# 9.4 A live change between the hold and the approval fails the approval with the changed-plan refusal.
family='{emails: [a@example.com, c@example.com]}'
manifest | write_manifest || die 'add c to the family policy again'
code=0
out=$(ci deploy "$late" --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1) || code=$?
expect_code "the agent's widening is held" 3 "$code" "$out"
note "$out"
expect_contains 'the held widening names the policy change' "$out" 'access policy family changes for every hostname that uses it'
id=$(held_id "$out")
[ -n "$id" ] || die 'the held widening names its approval' "$out"
# Someone adds c in Cloudflare, so the update the person would approve is no longer the plan.
payload=$(fake_state | jq -c --arg p "$family_id" '.access_policies[$p] | {name, decision, include: [{email: {email: "a@example.com"}}, {email: {email: "c@example.com"}}]}') ||
  die 'encode the live change'
api PUT "policies/$family_id" "$payload" >/dev/null || die 'change the family policy in Cloudflare'
mark=$(audit_mark) || die 'read the newest audit entry'
code=0
out=$(adm approve "$id" 2>&1) || code=$?
note "$out"
if [ "$code" -eq 0 ]; then fail 'the changed plan is not approved' "$out"; else pass 'the changed plan is not approved'; fi
expect_contains 'the refusal names the changed plan' "$out" 'the plan changed since it was requested'
expect_eq 'the changed approval failed' failed "$(adm approvals --all --json | jq -r --arg id "$id" '.[] | select(.id == $id) | .status')"
expect_eq 'the changed plan ran nothing' 0 "$(accepted_since "$mark")"

# 9.5 A held ingress apply that narrows the policy has no release diff; the approvals list still names the policy change
# and who logs in again.
make_ciadmin || die 'make an agent admin token'
family='{emails: [a@example.com]}'
manifest | write_manifest || die 'narrow the family policy for ingress apply'
cf=$(cloudflare_all) || die 'read Cloudflare before the held ingress apply'
code=0
out=$(cia ingress apply --manifest-dir "$MAN" 2>&1) || code=$?
expect_code "the agent's ingress apply is held" 3 "$code" "$out"
note "$out"
id=$(held_id "$out")
[ -n "$id" ] || die 'the held ingress apply names its approval' "$out"
out=$(adm approvals 2>&1) || die 'list the held ingress apply' "$out"
note "$out"
expect_contains 'approvals name the policy change' "$out" 'ingress  access policy family changes for every hostname that uses it'
expect_contains 'approvals name the re-login' "$out" "ingress  $late_host$relogin"
adm reject "$id" -m 'the policy stays' >/dev/null || die 'reject the held ingress apply' "$id"
expect_eq 'the held ingress apply leaves Cloudflare unchanged' "$cf" "$(cloudflare_all)"
finish
