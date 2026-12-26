#!/bin/bash
# Exercise the Access fixture, the guided Access token, the Access preflight and protected publication: Access objects
# before the guarded tunnel rule and DNS, membership revocation and its retry, rollback, takeover and denied writes. Then
# the cleanup: removing protection, hostnames, apps, managed ingress and a disposable environment deletes what Kedgr owns,
# after its rules and records, and releases what it adopted.
# Acceptance coverage by section:
# 0: A2, A3, A19; fixture/guide: A5, A17; 1: A1, A7; preflight: A5, A7;
# 2: A1, A3, A4, A6-A8; 3: A6, A7; 4: A7, A18; 5, 5a: A10, A18; 6: A3, A20 and D7;
# 7: A9; 8: origin connectivity only; 8a: A13, A14, A18; 8b: A11, A12, A18;
# 9.1: A11, A18; 9.2: A10, A11, A18; 9.3: A10, A18; 9.4: A18; 9.5: A10, A18;
# 10.1: A11; 10.2: A12; 10.3: A9, A12; 10.4: A9, A11, A12; 10.5: A12, A18;
# 10.6: A12, A18; 10.7: A12. The whole scenario contributes to A17.
# A2 validation, A4 organization/provider creation, A5 DNS-off permissions, A8 unrelated fields,
# A9 foreign marks, A10 group/rebind selectors, A14 detached policies/guards, A15 redirects,
# A18 migrations/locks and A19 reference/schema/platform checks also have focused Go tests.
# A16 needs the owner's real Cloudflare login and connector checks; this fake cannot prove it.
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
guide_out="$LOG/tui-access-$nonce"
refusal='Cloudflare Access needs Apps and Policies Edit permission'
app_a='' app_b='' policy='' adopt_app='' adopt_policy=''
# The disposable hosted environment that section 10 destroys.
ea="$ENVN-acc"
dis="dis-$nonce"
dis_service="$PROJECT-$ea-$dis-main"
dis_host="$dis.example.com"
ea_connector="$PROJECT-$ea-ingress-connector"
ea_added='' ea_token_set='' ea_destroyed=''
adopt_host="adopt-$nonce.example.com"
# The manifest's family policy and the hostnames of the late app, which is absent while late_hosts is empty.
family='{emails: [a@example.com, b@example.com], email_domains: [example.org]}'
late_hosts=''
# late_policy protects the late app's hostnames; extra_policy declares one more policy.
late_policy=family
extra_policy=''
# protected_line protects the environment; app_access and comp_access protect the image hostname and the first Compose hostname.
protected_line=''
app_access='        access: family'
comp_access=', access: family'
# sib_access protects the public sibling Compose hostname and sib_dropped leaves it out. alert_lines sends alerts to this run's webhook path through the
# alert_secret secret, which alert_set says this run set.
sib_access='' sib_dropped='' alert_lines='' alert_set=''
alert_secret=ACCESS_ALERT_URL
hook_path="/access/$PROJECT/$ENVN/$nonce"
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
$extra_policy
$alert_lines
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
YML
  [ -n "$sib_dropped" ] || printf '      - {hostname: %s, service: web, port: 80%s}\n' "$sib_host" "$sib_access" || return 1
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
        access: $late_policy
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
  if [ -n "$ea_added" ]; then
    # Only the disposable environment this run added is destroyed, by its exact project and environment.
    if [ -z "$ea_destroyed" ] && ! out=$(env_cmd "$PROJECT" "$ea" destroy --confirm "$PROJECT/$ea" 2>&1); then
      cleanup_fail 'destroy the disposable environment' "$out"
    fi
    refuse_existing_fixture_name service "$dis_service" || cleanup_fail 'confirm the disposable app service is gone'
    refuse_existing_fixture_name service "$ea_connector" || cleanup_fail 'confirm the disposable connector is gone'
    if [ -n "$ea_token_set" ]; then env_cmd "$PROJECT" "$ea" secret rm CF_API_TOKEN >/dev/null || cleanup_fail 'remove the disposable token'; fi
  fi
  if [ -n "$apply_attempted" ]; then
    # Removing managed ingress deletes the Access objects Kedgr owns, then the connector.
    if ! base_manifest | write_manifest; then
      cleanup_fail 'write the manifest without ingress'
    elif ! out=$(adm ingress apply --manifest-dir "$MAN" 2>&1); then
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
      if [ -n "$adopt_app" ]; then api DELETE "apps/$adopt_app" >/dev/null || cleanup_fail 'delete the adopted application'; fi
      if [ -n "$adopt_policy" ]; then api DELETE "policies/$adopt_policy" >/dev/null || cleanup_fail 'delete the adopted policy'; fi
    else
      cleanup_fail 'refuse cleanup of a different account'
    fi
    stop_proc "$cf_pid" "$CF_BIN" || cleanup_fail 'stop fake Cloudflare'
  fi
  if [ -n "$alert_set" ]; then adm secret rm "$alert_secret" >/dev/null || cleanup_fail 'remove the alert webhook secret'; fi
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
  rm -f "$token_file" "$auth_file" "$cf_pid" "$guide_script" "$guide_steps" "$work/listing.err" "$work/doctor.err" \
    "$work/connector.tar" "$work/stage/usr/local/bin/cloudflared" "$work/kedgr.yml" || cleanup_fail 'remove private fixture files'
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
jq -e --arg alert "$alert_secret" 'type == "array" and all(.[]; .name != "CF_API_TOKEN" and .name != "TUNNEL_TOKEN" and .name != $alert)' <<<"$secrets" >/dev/null || die 'reserve fixture token names'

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
# 0. The installed CLI validates the Access keys and session endpoints without contacting the agent.
out=$("$BIN" docs ingress 2>&1) || die 'read the generated Access reference' "$out"
for key in cloudflare.access.login cloudflare.access.session cloudflare.access.policies 'Needs 3.2.0-rc.2 or later'; do
  expect_contains "the reference names $key" "$out" "$key"
done
for session in 0s 720h 720h1ns; do
  manifest | sed '/^  '"$comp"':/,$d' | sed "/      login: \[onetimepin\]/a\\      session: $session" >"$work/kedgr.yml" || die 'write session validation input'
  code=0
  out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$work" 2>&1) || code=$?
  if [ "$session" = 720h1ns ]; then
    expect_code 'the CLI refuses a session above the maximum' 1 "$code" "$out"
    expect_contains 'the session refusal names its bounds' "$out" 'Cloudflare Access session must be from 0s to 720h'
  else
    expect_code "the CLI accepts session $session" 0 "$code" "$out"
  fi
done
manifest | sed 's/access: family/access: missing/g' >"$work/kedgr.yml" || die 'write invalid policy references'
code=0
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$work" 2>&1) || code=$?
expect_code 'the CLI refuses unknown image and Compose policies' 1 "$code" "$out"
expect_contains 'validation identifies the image reference' "$out" "apps.$app.roles.main.access"
expect_contains 'validation identifies the Compose reference' "$out" "apps.$comp.hostnames.0.access"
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
exec '$BIN' secret set CF_API_TOKEN -e '$ENVN' --config '$RUN/admin.json' --manifest-dir '$MAN'
SH
cat >"$guide_steps" <<JSON || die 'write guide steps'
[
 {"wait_text":"Enter an existing API token", "timeout":"30s"},
 {"type":"2"}, {"keys":["enter"]},
 {"wait_text":"Value of CF_API_TOKEN (hidden", "timeout":"30s"},
 {"snapshot":"guide"},
 {"type":"$KEDGR_ACCESS_GUIDE_TOKEN"}, {"keys":["enter"]},
 {"wait_text":"checked: the token can read Cloudflare Access", "timeout":"30s"},
 {"snapshot":"checked"}, {"expect_exit":0}
]
JSON
out=$("$TUI_BIN" --command "bash $guide_script" --size 1000x40 --script "$guide_steps" --out "$guide_out" --timeout 90s --redact-env KEDGR_ADMIN_TOKEN 2>&1); code=$?
rm -f "$guide_steps" || die 'remove guide steps'
token_set=1
expect_code 'guided token entry' 0 "$code" "$out"
if grep -rqF -e "$KEDGR_ACCESS_GUIDE_TOKEN" "$guide_out"; then
  fail 'guide artifacts contain no token' 'the token appeared in a driver artifact or the guide output'
else
  pass 'guide artifacts contain no token'
fi
unset KEDGR_ACCESS_GUIDE_TOKEN
guide="$guide_out/guide.txt"
guide_text=$(cat "$guide") || die 'read guide snapshot' "$guide"
link=$(grep -E '^  https://dash\.cloudflare\.com/' "$guide") || die 'guide prints the token link' "$guide_text"
keys=$(sed -En 's/.*[?&]permissionGroupKeys=([^&]*).*/\1/p' <<<"$link") || die 'read permission keys'
keys=${keys//+/ }
keys=$(printf '%b' "${keys//%/\\x}") || die 'decode permission keys'
jq -e --arg tunnel c07321b023e944ff818fec44d8203567 '[.[] | [.key, .type]] == [[$tunnel,"edit"],["dns","edit"],["access","edit"],["access_acct","edit"]]' <<<"$keys" >/dev/null ||
  die 'link asks for tunnel, DNS and both Access permissions' "$keys"
pass 'link asks for tunnel, DNS and both Access permissions'
secrets=$(adm secret list --json) || die 'list secrets after the guide'
jq -e 'any(.[]; .name == "CF_API_TOKEN")' <<<"$secrets" >/dev/null || die 'the guide stores the checked token' "$secrets"
pass 'the guide stores the checked token'
expect_contains 'guide explains Access applications' "$guide_text" 'Access: Apps and Policies lets Kedgr manage'
expect_contains 'guide explains the Access organization' "$guide_text" 'Access: Organizations, Identity Providers, and Groups lets it read the Zero Trust team name'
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
expect_eq 'ingress status reports no session before an application has it' null "$(adm ingress status --json | jq -c .access_session)"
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

# 3. A protected hostname deployed after ingress apply gets its application before its rule and DNS; a repeat writes nothing,
# and neither does an unchanged deploy of another app, whose rule is behind the late one.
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
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || die 'repeat the image deploy' "$out"
state=$(fake_state) || die 'read fake state after the repeat'
expect_eq 'repeated deploys of two apps write nothing to Cloudflare' '[]' "$(jq -c --argjson n "$n" '[.writes[$n:][].kind]' <<<"$state")"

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
# USERS (default 4) of them. No rule changes, so the tunnel configuration is not written.
revoked() {
  jq -e --argjson n "$2" --argjson count "${3:-4}" --arg policy "$family_id" '
    [.access_apps[] | select(.policies[0].id == $policy) | .id] as $users |
    .writes[$n:] as $w | ($users | length) == $count and
    ($w[0] | .kind == "policy_update" and .target == $policy) and
    all($w[1:][]; .kind == "revoke_tokens") and
    ([$w[1:][] | .target] | sort) == ($users | sort)' <<<"$1" >/dev/null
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

# 5a. A revocation Cloudflare refuses fails the deploy that removed a member but holds back no other. The agent remembers it
# across a restart, and an unchanged deploy after the fault clears revokes that application alone, once.
family='{emails: [a@example.com, b@example.com]}'
manifest | write_manifest || die 'add b to the family policy again'
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || die 'deploy the added member' "$out"
family='{emails: [a@example.com]}'
manifest | write_manifest || die 'remove b from the family policy again'
state=$(fake_state) || die 'read fake state before the refused revocation'
owed=$(app_id "$state" "$comp_host") || die 'read the application whose revocation is refused'
users=$(jq -c --arg policy "$family_id" '[.access_apps[] | select(.policies[0].id == $policy) | .id] | sort' <<<"$state") || die 'read the applications of the family policy'
others=$(jq -c --arg owed "$owed" 'map(select(. != $owed))' <<<"$users") || die 'read the applications whose revocation is accepted'
expect_eq 'three other applications use the family policy' 3 "$(jq 'length' <<<"$others")"
config=$(jq -c '.configs[.tunnels[0].id]' <<<"$state") || die 'snapshot rules before the refused revocation'
# revocations STATE N: the applications revoked after the first N writes, sorted.
revocations() { jq -c --argjson n "$2" '[.writes[$n:][] | select(.kind == "revoke_tokens") | .target] | sort' <<<"$1"; }
owed_problem='has sessions still to revoke after an access policy change; run ingress apply'
fault POST "apps/$owed/revoke_tokens" 500 || die 'refuse one revocation'
n=$(jq '.writes | length' <<<"$state")
code=0
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'a refused revocation fails the deploy' "$out"; else pass 'a refused revocation fails the deploy'; fi
expect_contains 'the deploy names the refused revocation' "$out" 'Cloudflare Access token revocation failed'
state=$(fake_state) || die 'read fake state after the refused revocation'
expect_eq 'a refused revocation holds back no other' "$others" "$(revocations "$state" "$n")"
expect_eq 'the policy was narrowed before the refusal' '[{"email":{"email":"a@example.com"}}]' \
  "$(jq -c --arg policy "$family_id" '.access_policies[$policy].include' <<<"$state")"
expect_eq 'a refused revocation keeps the tunnel rules' "$config" "$(jq -c '.configs[.tunnels[0].id]' <<<"$state")"
stop_agent || die 'stop the agent that owes a revocation'
start_agent || die 'restart the agent that owes a revocation'
out=$(adm ingress status 2>&1) || die 'read ingress status with a revocation owed' "$out"
expect_contains 'ingress status names the owed revocation and its remedy' "$out" "1 Access application $owed_problem"
clear_faults || die 'accept revocations again'
n=$(jq '.writes | length' <<<"$state")
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || die 'repeat the deploy after the fault clears' "$out"
state=$(fake_state) || die 'read fake state after the retry'
expect_eq 'an unchanged deploy retries exactly the owed revocation' "[{\"kind\":\"revoke_tokens\",\"target\":\"$owed\"}]" \
  "$(jq -c --argjson n "$n" '[.writes[$n:][] | {kind, target}]' <<<"$state")"
out=$(adm ingress status 2>&1) || die 'read ingress status after the retry' "$out"
expect_eq 'ingress status no longer reports the revocation' '' "$(grep -F "$owed_problem" <<<"$out")"
n=$(jq '.writes | length' <<<"$state")
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || die 'repeat the deploy once more' "$out"
state=$(fake_state) || die 'read fake state after the second repeat'
expect_eq 'a finished revocation is not repeated' '[]' "$(jq -c --argjson n "$n" '[.writes[$n:][].kind]' <<<"$state")"

# 6. A rollback after ingress apply narrowed the policy keeps the live policy, even after an agent restart.
family='{emails: [a@example.com, c@example.com]}'
manifest | write_manifest || die 'add c to the family policy'
n=$(jq '.writes | length' <<<"$state")
out=$(adm deploy "$app" --version v2 --manifest-dir "$MAN" 2>&1) || die 'deploy with two addresses' "$out"
state=$(fake_state) || die 'read fake state after adding a member'
policy_after=$(jq -c --arg policy "$family_id" '.access_policies[$policy] | {id: .id, include: .include}' <<<"$state") || die 'read the widened family policy'
expect_eq 'adding a member stores both intended emails' \
  "{\"id\":\"$family_id\",\"include\":[{\"email\":{\"email\":\"a@example.com\"}},{\"email\":{\"email\":\"c@example.com\"}}]}" "$policy_after"
jq -e --argjson n "$n" --arg policy "$family_id" '
  any(.writes[$n:][]; .kind == "policy_update" and .target == $policy) and
  all(.writes[$n:][]; .kind != "revoke_tokens")' <<<"$state" >/dev/null || die 'adding a member updates only its policy without revoking users' "$state"
pass 'adding a member does not revoke users'
out=$(adm deploy "$app" --version v1 --manifest-dir "$MAN" 2>&1) || die 'deploy again with two addresses' "$out"
family='{emails: [a@example.com]}'
# The old releases use the default session. ingress apply changes the environment-wide session without a new app release.
manifest | sed '/      login: \[onetimepin\]/a\      session: 24h' | write_manifest || die 'remove c and change the environment session'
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
protected "$state" "$hostname" 24h || die 'rollback keeps the stored environment session' "$state"
pass 'rollback keeps the stored environment session rather than the historical default'
# Restore the default for the later independent assertions.
manifest | write_manifest || die 'restore the default session'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply the default session' "$out"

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

# 8a. ingress status reports the application and global sessions. A hostname meant to be protected that is not fails the
# doctor and alerts through the monitor: after a failed protection, across a restart and after its application is deleted
# in Cloudflare. An ingress apply repairs it, and an ingress apply that makes it public stops expecting protection. An agent
# start evaluates the monitor's checks at once, so each monitor result below follows a restart instead of a wait.
status=$(adm ingress status --json) || die 'read ingress status'
jq -e --arg host "$comp_host" --arg sib "$sib_host" '
  .access_session == "168h" and .global_session == "24h" and .global_session_shorter == true and
  ([.routes[] | select(.hostname == $host) | [.access, .access_session]] | unique == [["family","168h"]]) and
  all(.routes[] | select(.hostname == $sib); .access == null and .access_session == null)' <<<"$status" >/dev/null ||
  die 'ingress status reports the application and global sessions' "$status"
pass 'ingress status reports the application and global sessions'
out=$(adm ingress status 2>&1) || die 'read ingress status text' "$out"
expect_contains 'ingress status explains the shorter global login' "$out" \
  'Global login lasts 24h. Opening another protected app may require a new login before the 168h application session ends.'
expect_eq 'ingress status keeps the redirect and token out' '' "$(grep -iE 'cloudflareaccess|kid=|meta=|bearer' <<<"$out")"
fault GET organizations 500 || die 'make the global session unavailable'
status=$(adm ingress status --json) || die 'read status with an unavailable organization'
jq -e '.access_session == "168h" and .global_session == "unavailable" and (.global_session_shorter // false) == false' <<<"$status" >/dev/null ||
  die 'unavailable session data does not invent a duration or comparison' "$status"
pass 'unavailable session data does not invent a duration or comparison'
clear_faults || die 'restore organization reads'

# doctor_access: the doctor's exit code and its ingress_access checks, as "CODE JSON".
doctor_access() {
  local out code=0
  out=$(adm doctor --json 2>"$work/doctor.err") || code=$?
  printf '%s %s\n' "$code" "$(jq -c '[.checks[] | select(.name == "ingress_access")]' <<<"$out")"
}
healthy_access='[{"name":"ingress_access","ok":true,"critical":true,"detail":"every published protected hostname has its Access application, policy and connector guard"}]'
missing_sib="[{\"name\":\"ingress_access\",\"ok\":false,\"critical\":true,\"detail\":\"$sib_host: no Access application\"}]"
# monitor_access STATE: the monitor's one stored ingress_access check is in STATE.
monitor_access() { adm checks --json | jq -e --arg state "$1" '[.. | objects | select(.name? == "ingress_access")] | length == 1 and .[0].state == $state' >/dev/null; }
# access_alerts: the ingress_access alerts of this environment the run's webhook path received, as [state, detail] pairs.
access_alerts() {
  hook_requests | jq -c --arg path "$hook_path" --arg project "$PROJECT" --arg env "$ENVN" '
    [.[] | select(.method == "POST" and .path == $path) | .body | fromjson |
      select(.kind == "check" and .name == "ingress_access" and .project == $project and .environment == $env) | [.state, .detail]]'
}
alerts_are() { [ "$(access_alerts)" = "$1" ]; }
restart_agent() { stop_agent && start_agent; }
# sib_app STATE: the applications that protect the sibling hostname, as [id, aud, policy IDs] rows.
sib_app() { jq -c --arg host "$sib_host" '[.access_apps[] | select(.destinations[0].uri == $host) | [.id, .aud, [.policies[].id]]]' <<<"$1"; }
sib_rule() { jq -c --arg host "$sib_host" '[.configs[.tunnels[0].id].ingress[] | select(.hostname == $host)]' <<<"$1"; }
sib_record() { jq -c --arg host "$sib_host" '[.records["example.com"][] | select(.name == $host)]' <<<"$1"; }
read -r code checks < <(doctor_access) || die 'run the doctor'
expect_eq 'the doctor finds every protected hostname guarded' "$healthy_access" "$checks"
expect_code 'the doctor passes while every protected hostname is guarded' 0 "$code" "$checks"
fault GET identity_providers 500 || die 'refuse unrelated identity provider reads'
read -r code checks < <(doctor_access) || die 'run the doctor with identity provider reads refused'
clear_faults || die 'clear the identity provider fault'
expect_eq 'the doctor stays healthy when identity providers are unavailable' "$healthy_access" "$checks"
expect_code 'the doctor exits 0 when identity providers are unavailable' 0 "$code" "$checks"

# 1. The public sibling hostname is deployed, with alerts to this run's webhook path.
printf '%s' "http://$HOOK_LISTEN$hook_path" | adm secret set "$alert_secret" >/dev/null || die 'set the alert webhook secret'
alert_set=1
alert_lines="alerts:
  webhook:
    url_secret: $alert_secret"
manifest | write_manifest || die 'add alerts to the manifest'
out=$(adm deploy "$comp" --manifest-dir "$MAN" 2>&1) || die 'deploy the Compose app with alerts' "$out"
state=$(fake_state) || die 'read fake state before the protection'
rule=$(sib_rule "$state") && record=$(sib_record "$state") || die 'capture the sibling rule and record'
jq -e 'length == 1 and .[0].originRequest.access == null' <<<"$rule" >/dev/null || die 'the sibling has one public rule' "$rule"
jq -e 'length == 1' <<<"$record" >/dev/null || die 'the sibling has one DNS record' "$record"

# 2. Protecting it under a new policy fails at the policy creation. The release stays, and so do the public rule and record.
extra_policy='        guard: {emails: [a@example.com]}'
sib_access=', access: guard'
manifest | write_manifest || die 'protect the sibling hostname with a new policy'
fault POST policies 500 || die 'inject a failed policy creation'
code=0
out=$(adm deploy "$comp" --manifest-dir "$MAN" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'the failed policy creation fails the deploy' "$out"; else pass 'the failed policy creation fails the deploy'; fi
expect_contains 'the deploy names the Access failure' "$out" 'Cloudflare Access update failed'
state=$(fake_state) || die 'read fake state after the failed protection'
expect_eq 'the failed protection keeps the public rule' "$rule" "$(sib_rule "$state")"
expect_eq 'the failed protection keeps the DNS record' "$record" "$(sib_record "$state")"
expect_eq 'the failed protection creates no application' '[]' "$(sib_app "$state")"

# 3. After a restart on the same store and account, the doctor fails and names the hostname, and the monitor alerts.
restart_agent || die 'restart the agent after the failed protection'
read -r code checks < <(doctor_access) || die 'run the doctor after the restart'
expect_eq 'the doctor names the unprotected hostname' "$missing_sib" "$checks"
if [ "$code" -eq 0 ]; then fail 'the doctor exits nonzero' "$checks"; else pass 'the doctor exits nonzero'; fi
code=0
out=$(adm doctor 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'the doctor text exits nonzero' "$out"; else pass 'the doctor text exits nonzero'; fi
expect_contains 'the doctor text names the hostname' "$out" "$sib_host: no Access application"
if wait_for 'the monitor finds the hostname unprotected' monitor_access critical; then pass 'the monitor finds the hostname unprotected'; else fail 'the monitor finds the hostname unprotected' "$(adm checks --json)"; fi
critical_sib="[\"critical\",\"$sib_host: no Access application\"]"
if wait_for 'the critical alert' alerts_are "[$critical_sib]"; then pass 'the webhook gets one critical alert'; else fail 'the webhook gets one critical alert' "$(access_alerts)"; fi

# 4. With the fault cleared, ingress apply protects the hostname. The doctor passes, and the monitor sends the recovery.
clear_faults || die 'clear the failed policy creation'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply the protection' "$out"
state=$(fake_state) || die 'read fake state after the protection'
guard_id=$(jq -er --arg name "$scope:policy:guard" '[.access_policies[] | select(.name == $name)] | select(length == 1) | .[0].id' <<<"$state") ||
  die 'one guard policy' "$state"
first=$(sib_app "$state") || die 'read the sibling application'
jq -e --arg policy "$guard_id" 'length == 1 and .[0][2] == [$policy]' <<<"$first" >/dev/null || die 'the guard policy protects the sibling' "$first"
expect_eq 'the sibling rule requires its application' "$(jq -c '.[0][1]' <<<"$first")" "$(sib_rule "$state" | jq -c '.[0].originRequest.access.audTag[0]')"
read -r code checks < <(doctor_access) || die 'run the doctor after the protection'
expect_eq 'the doctor passes after the protection' "$healthy_access" "$checks"
expect_code 'the doctor exits 0 after the protection' 0 "$code" "$checks"
restart_agent || die 'restart the agent after the protection'
if wait_for 'the monitor finds the hostname protected' monitor_access ok; then pass 'the monitor finds the hostname protected'; else fail 'the monitor finds the hostname protected' "$(adm checks --json)"; fi
recovered='["ok","every published protected hostname has its Access application, policy and connector guard"]'
if wait_for 'the recovery alert' alerts_are "[$critical_sib,$recovered]"; then pass 'the webhook gets the recovery'; else fail 'the webhook gets the recovery' "$(access_alerts)"; fi

# 5. Deleting the application in Cloudflare leaves the guard unchanged, and the doctor and the monitor report it again.
rule=$(sib_rule "$state")
curl_local -fsS -X DELETE "http://$addr/_fake/access/apps/$(jq -r '.[0][0]' <<<"$first")" >/dev/null || die 'delete the sibling application in Cloudflare'
state=$(fake_state) || die 'read fake state after the deletion'
expect_eq 'the deletion keeps the guard' "$rule" "$(sib_rule "$state")"
read -r code checks < <(doctor_access) || die 'run the doctor after the deletion'
expect_eq 'the doctor names the hostname again' "$missing_sib" "$checks"
expect_code 'the doctor exits 1 after the deletion' 1 "$code" "$checks"
restart_agent || die 'restart the agent after the deletion'
if wait_for 'the second critical alert' alerts_are "[$critical_sib,$recovered,$critical_sib]"; then pass 'the webhook gets a second critical alert'; else fail 'the webhook gets a second critical alert' "$(access_alerts)"; fi
if wait_for 'the monitor stores the deletion as critical' monitor_access critical; then pass 'the monitor stores the deletion as critical'; else fail 'the monitor stores the deletion as critical' "$(adm checks --json)"; fi
fault GET apps 500 || die 'make Access application reads unavailable'
restart_agent || die 'restart the agent while Access application reads fail'
if wait_for 'the monitor records unknown during the outage' monitor_access unknown; then pass 'the monitor records unknown during the outage'; else fail 'the monitor records unknown during the outage' "$(adm checks --json)"; fi
unresolved_access='[{"name":"ingress_access","ok":false,"critical":true,"detail":"Cloudflare Access unavailable. The monitor has an unresolved critical Access incident. Earlier details are unavailable."}]'
read -r code checks < <(doctor_access) || die 'run the doctor during the outage'
expect_eq 'the doctor keeps the unresolved critical incident during the outage' "$unresolved_access" "$checks"
expect_code 'the doctor exits 1 during the outage after a critical incident' 1 "$code" "$checks"
expect_eq 'the outage sends no extra alert or recovery' "[$critical_sib,$recovered,$critical_sib]" "$(access_alerts)"
clear_faults || die 'clear the Access application read fault'

# 6. ingress apply creates a new application, and the guard follows its audience.
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'repair the protection' "$out"
state=$(fake_state) || die 'read fake state after the repair'
second=$(sib_app "$state") || die 'read the new sibling application'
jq -e --argjson first "$first" --arg policy "$guard_id" 'length == 1 and .[0][0] != $first[0][0] and .[0][2] == [$policy]' <<<"$second" >/dev/null ||
  die 'the repair creates a new application' "$second"
expect_eq 'the guard requires the new audience' "$(jq -c '.[0][1]' <<<"$second")" "$(sib_rule "$state" | jq -c '.[0].originRequest.access.audTag[0]')"
read -r code checks < <(doctor_access) || die 'run the doctor after the repair'
expect_eq 'the doctor passes after the repair' "$healthy_access" "$checks"
expect_code 'the doctor exits 0 after the repair' 0 "$code" "$checks"
restart_agent || die 'restart the agent after the repair'
if wait_for 'the second recovery alert' alerts_are "[$critical_sib,$recovered,$critical_sib,$recovered]"; then pass 'the webhook gets a second recovery'; else fail 'the webhook gets a second recovery' "$(access_alerts)"; fi

# 7. ingress apply without the access reference makes the hostname public while the protected release stays. After a
# restart, neither the doctor nor the monitor expects it to be protected.
sib_access=''
manifest | write_manifest || die 'make the sibling public'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply the sibling unprotection' "$out"
state=$(fake_state) || die 'read fake state after the unprotection'
expect_eq 'the unprotection deletes the sibling application' '[]' "$(sib_app "$state")"
jq -e 'length == 1 and .[0].originRequest.access == null' <<<"$(sib_rule "$state")" >/dev/null || die 'the sibling rule is public again' "$(sib_rule "$state")"
# A restarted agent answers before its monitor evaluates, and the stored row still holds the repair's ok. With Access
# reads refused, the first evaluation after a start is unknown, which no earlier result was; the start after the fault
# clears must then store ok over that unknown. Both prove an evaluation after the restart.
fault GET '' 500 || die 'refuse Access reads'
restart_agent || die 'restart the agent after the unprotection'
if wait_for 'the restarted monitor evaluates' monitor_access unknown; then pass 'the restarted monitor evaluates the check'; else fail 'the restarted monitor evaluates the check' "$(adm checks --json)"; fi
clear_faults || die 'allow Access reads again'
restart_agent || die 'restart the agent with Access reads allowed'
read -r code checks < <(doctor_access) || die 'run the doctor after the unprotection'
expect_eq 'the doctor no longer expects the sibling protected' "$healthy_access" "$checks"
expect_code 'the doctor exits 0 after the unprotection' 0 "$code" "$checks"
if wait_for 'the monitor after the unprotection' monitor_access ok; then pass 'the monitor no longer expects the sibling protected'; else fail 'the monitor no longer expects the sibling protected' "$(adm checks --json)"; fi
expect_eq 'the unprotection sends no alert' "[$critical_sib,$recovered,$critical_sib,$recovered]" "$(access_alerts)"
expect_eq 'no alert shows a redirect or token' '' "$(hook_requests | grep -ioE 'cloudflareaccess|kid=|meta=|bearer' | sed -n '1p')"

# The rest of the scenario starts from the state before this section: no guard policy, no alerts and a Compose release
# without the sibling's protection.
extra_policy='' alert_lines=''
manifest | write_manifest || die 'drop the guard policy and the alerts'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply without the guard policy' "$out"
out=$(adm deploy "$comp" --manifest-dir "$MAN" 2>&1) || die 'redeploy the Compose app without alerts' "$out"
state=$(fake_state) || die 'read fake state after the restore'
expect_eq 'the guard policy is gone' 'null' "$(jq -c --arg id "$guard_id" '.access_policies[$id]' <<<"$state")"
adm secret rm "$alert_secret" >/dev/null || die 'remove the alert webhook secret'
alert_set=''

# 8b. A rule Kedgr adopted keeps the guard Kedgr put on it when its hostname is dropped, and Kedgr still knows the guard as
# its own: the hostname can be protected again, repaired after an outside deletion and a failed tunnel update, and made
# public again, each after an agent restart and without a replacement. The manual rule survives all of it.
sib_dropped=1
manifest | write_manifest || die 'drop the sibling hostname'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply without the sibling hostname' "$out"
sib_service=$(sib_rule "$state" | jq -er 'select(length == 1) | .[0].service') || die 'read the sibling service'
state=$(fake_state) || die 'read fake state without the sibling hostname'
expect_eq 'the sibling hostname has no rule' '[]' "$(sib_rule "$state")"
tunnel_id=$(jq -er '.tunnels[0].id' <<<"$state") || die 'read the tunnel ID'
config_path="/accounts/$account/cfd_tunnel/$tunnel_id/configurations"
# put_config FILTER [ARGS]: the operator changes the live tunnel configuration with a jq filter.
put_config() {
  local body
  body=$(jq -c --arg tunnel "$tunnel_id" "${@:2}" ".configs[\$tunnel] | $1 | {config: .}" <<<"$state") || return 1
  curl_local -fsS -X PUT -H "@$auth_file" -H 'Content-Type: application/json' --data-binary "$body" "http://$addr/client/v4$config_path" >/dev/null
}
manual_rule=$(jq -nc --arg host "$sib_host" --arg service "$sib_service" '{hostname: $host, service: $service, originRequest: {connectTimeout: "5s"}}') || die 'encode the manual rule'
put_config '.ingress = [$rule] + .ingress' --argjson rule "$manual_rule" || die 'add the manual rule'
manual_rule=$(jq -cS '[.]' <<<"$manual_rule")
# sib_live: reads the state and prints nothing; sib_now is then the sibling's rules with sorted keys.
sib_live() { state=$(fake_state) && sib_now=$(sib_rule "$state" | jq -cS .); }
# unguarded RULES: RULES without their Access guards.
unguarded() { jq -cS 'map(del(.originRequest.access))' <<<"$1"; }
# sib_guarded LABEL: the sibling's one rule requires exactly its one application, and is otherwise the manual rule.
sib_guarded() {
  protected "$state" "$sib_host" 168h || die "$1" "$state"
  pass "$1"
  expect_eq "$1 on the manual rule" "$manual_rule" "$(unguarded "$sib_now")"
}
sib_dropped='' sib_access=', access: family'
manifest | write_manifest || die 'protect the hostname of the manual rule'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'adopt and protect the manual rule' "$out"
sib_live || die 'read fake state after the adoption'
sib_guarded 'the adopted rule is guarded'
guarded_rule=$sib_now

# Dropped: the application goes, the rule and its guard stay. Protected again: a new application, and the guard follows.
sib_dropped=1
manifest | write_manifest || die 'drop the hostname of the manual rule'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'release the manual rule' "$out"
sib_live || die 'read fake state after the release'
expect_eq 'the release deletes the application' '[]' "$(sib_app "$state")"
expect_eq 'the released rule keeps its guard' "$guarded_rule" "$sib_now"
restart_agent || die 'restart the agent after the release'
sib_dropped=''
manifest | write_manifest || die 'protect the released hostname again'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'protect the released rule again' "$out"
sib_live || die 'read fake state after protecting the released rule'
sib_guarded 'the released rule is guarded again'
if [ "$sib_now" = "$guarded_rule" ]; then fail 'the guard requires the new application' "$sib_now"; else pass 'the guard requires the new application'; fi
guarded_rule=$sib_now

# The application is deleted outside Kedgr, and the run that recreates it cannot write the tunnel. After a restart the next
# run only moves the guard to the application that already exists.
sib_id=$(app_id "$state" "$sib_host") || die 'find the application of the manual rule'
curl_local -fsS -X DELETE "http://$addr/_fake/access/apps/$sib_id" >/dev/null || die 'delete the application in Cloudflare'
curl_local -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "$(jq -nc --arg prefix "$config_path" '{method: "PUT", prefix: $prefix, status: 500}')" "http://$addr/_fake/fail" >/dev/null ||
  die 'refuse the configuration PUT of the repair'
code=0
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'a failed tunnel update fails the repair' "$out"; else pass 'a failed tunnel update fails the repair'; fi
expect_contains 'the failed repair names the publication' "$out" 'ingress publish failed'
sib_live || die 'read fake state after the failed repair'
recreated=$(app_id "$state" "$sib_host") || die 'find the recreated application'
if [ "$recreated" = "$sib_id" ]; then fail 'the failed repair created a new application' "$recreated"; else pass 'the failed repair created a new application'; fi
expect_eq 'the failed repair keeps the old guard' "$guarded_rule" "$sib_now"
restart_agent || die 'restart the agent after the failed repair'
clear_faults || die 'allow configuration writes again'
n=$(jq '.writes | length' <<<"$state")
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'finish the repair' "$out"
sib_live || die 'read fake state after the repair is finished'
expect_eq 'the next run writes only the tunnel configuration' "[[\"config_put\",\"$tunnel_id\"]]" \
  "$(jq -c --argjson n "$n" '[.writes[$n:][] | [.kind, .target]]' <<<"$state")"
sib_guarded 'the finished repair guards the rule'
expect_eq 'the finished repair keeps the recreated application' "$recreated" "$(app_id "$state" "$sib_host")"

# Dropped and then public: only the guard comes off. Dropped once more, the manual rule is still there.
sib_dropped=1
manifest | write_manifest || die 'drop the hostname of the manual rule again'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'release the manual rule again' "$out"
restart_agent || die 'restart the agent after the second release'
sib_dropped='' sib_access=''
manifest | write_manifest || die 'make the released hostname public'
out=$(adm ingress apply --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview the public hostname' "$out"
expect_contains 'the preview says the guard comes off' "$out" "$sib_host becomes public; Kedgr removes the Access guard it left on the route"
sib_live || die 'read fake state before the public hostname'
n=$(jq '.writes | length' <<<"$state")
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'publish the released hostname without protection' "$out"
sib_live || die 'read fake state after the public hostname'
expect_eq 'the public hostname has the manual rule without a guard' "$manual_rule" "$sib_now"
expect_eq 'the public hostname writes no Access object' '[]' \
  "$(jq -c --argjson n "$n" '[.writes[$n:][].kind | select(test("^(app|policy|idp)_|^revoke_tokens$"))]' <<<"$state")"
sib_dropped=1
manifest | write_manifest || die 'drop the public hostname'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'release the public rule' "$out"
sib_live || die 'read fake state after the last release'
expect_eq 'the manual rule stays after the last release' "$manual_rule" "$sib_now"
# The rest of the scenario starts with a public sibling whose rule Kedgr created.
put_config '.ingress |= map(select(.hostname != $host))' --arg host "$sib_host" || die 'remove the manual rule'
sib_dropped=''
manifest | write_manifest || die 'publish the sibling hostname again'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply the sibling hostname again' "$out"
state=$(fake_state) || die 'read fake state after section 8b'
jq -e 'length == 1 and .[0].originRequest == null' <<<"$(sib_rule "$state")" >/dev/null || die 'the sibling has its own public rule again' "$(sib_rule "$state")"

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
held_id() { sed -n 's/^held for approval: \([^ ]*\) .*/\1/p' <<<"$1" | sed -n '1p'; }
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

# 10. Cleanup. Kedgr deletes the Access objects it owns only after their rules and DNS records are settled, and releases
# the ones it adopted. An ingress apply first settles the family policy that 9.4 changed in Cloudflare.
manifest | write_manifest || die 'write the manifest for the cleanup'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'settle the family policy' "$out"
tunnel_id=$(fake_state | jq -er '.tunnels[0].id') || die 'read the tunnel ID'
# access_writes STATE N: the Access writes after the first N, as [kind, target] pairs.
access_writes() {
  jq -c --argjson n "$2" '[.writes[$n:][] | select(.kind | test("^(app|policy|idp)_|^revoke_tokens$")) | [.kind, .target]]' <<<"$1"
}
# settled_first STATE N: every configuration and DNS write after the first N comes before the first Access deletion.
settled_first() {
  jq -e --argjson n "$2" '.writes[$n:] as $w |
    ([range(0; $w | length) | select($w[.].kind == "app_delete" or $w[.].kind == "policy_delete")] | min) as $first |
    $first != null and all(range(0; $w | length); ($w[.].kind | test("^(config_put|record_)") | not) or . < $first)' <<<"$1" >/dev/null
}
# rule_of STATE HOST: HOST's rules in the tunnel configuration.
rule_of() { jq -cS --arg host "$2" '[.configs[.tunnels[0].id].ingress[] | select(.hostname == $host)]' <<<"$1"; }
# record_of STATE HOST: the ID of HOST's one DNS record.
record_of() { jq -er --arg host "$2" '[.records["example.com"][] | select(.name == $host) | .id] | select(length == 1) | .[0]' <<<"$1"; }

# 10.1 The image hostname becomes public: the PUT takes the guard off its rule, then its application is deleted. Its
# record and service stay, and the Compose hostname stays protected.
app_access=''
manifest | write_manifest || die 'make the image hostname public'
state=$(fake_state) || die 'read fake state before the public transition'
n=$(jq '.writes | length' <<<"$state")
public_id=$(app_id "$state" "$hostname") || die 'find the image hostname application' "$state"
rule=$(rule_of "$state" "$hostname") && records=$(jq -c '.records' <<<"$state") || die 'snapshot the rule and records'
saved_app=$(jq -cS --arg id "$public_id" '.access_apps[$id]' <<<"$state") || die 'snapshot the application before unprotection'
curl_local -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "$(jq -nc --arg prefix "/accounts/$account/cfd_tunnel/$tunnel_id/configurations" '{method:"PUT",prefix:$prefix,status:500}')" \
  "http://$addr/_fake/fail" >/dev/null || die 'refuse the unprotection configuration PUT'
code=0
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'a failed rule update refuses unprotection' "$out"; else pass 'a failed rule update refuses unprotection'; fi
expect_contains 'the failed rule update names publication failure' "$out" 'ingress publish failed'
state=$(fake_state) || die 'read fake state after the refused unprotection'
jq -e --argjson n "$n" --arg path "/accounts/$account/cfd_tunnel/$tunnel_id/configurations" '
  any(.writes[$n:][]; .kind == "injected_failure" and .method == "PUT" and .path == $path and .target == "HTTP 500")' <<<"$state" >/dev/null ||
  die 'unprotection reaches the exact refused configuration PUT' "$state"
pass 'unprotection reaches the exact refused configuration PUT'
expect_eq 'the failed rule update keeps the Access application' "$saved_app" "$(jq -cS --arg id "$public_id" '.access_apps[$id]' <<<"$state")"
expect_eq 'the failed rule update keeps the protected rule' "$rule" "$(rule_of "$state" "$hostname")"
expect_eq 'the failed rule update keeps DNS' "$records" "$(jq -c '.records' <<<"$state")"
policy_state=$(curl_local -fsS -H "Authorization: Bearer $KEDGR_ADMIN_TOKEN" \
  "http://$AGENT_LISTEN/v1/projects/$PROJECT/environments/$ENVN/agent") || die 'read policy after the failed rule update'
jq -e '.protected == false and .effective_protected == true' <<<"$policy_state" >/dev/null || die 'the failed rule update keeps the protected environment' "$policy_state"
pass 'the failed rule update keeps the protected environment'
clear_faults || die 'restore configuration writes'
n=$(jq '.writes | length' <<<"$state")
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply the public transition' "$out"
state=$(fake_state) || die 'read fake state after the public transition'
expect_eq 'the public transition writes the configuration, then deletes the application' \
  "[[\"config_put\",\"$tunnel_id\"],[\"app_delete\",\"$public_id\"]]" \
  "$(jq -c --argjson n "$n" '[.writes[$n:][] | [.kind, .target]]' <<<"$state")"
expect_eq 'the public rule keeps its service and loses only the guard' \
  "$(jq -cS 'map(.originRequest |= del(.access) | if .originRequest == {} then del(.originRequest) else . end)' <<<"$rule")" "$(rule_of "$state" "$hostname")"
expect_eq 'the public transition keeps the DNS records' "$records" "$(jq -c '.records' <<<"$state")"
protected "$state" "$comp_host" 168h || die 'the Compose hostname stays protected' "$state"
pass 'the Compose hostname stays protected'

# 10.2 A hostname the late app drops loses its rule and record before its application.
late_hosts="$late_host, $take_host"
manifest | write_manifest || die 'drop the second late hostname'
n=$(jq '.writes | length' <<<"$state")
late2_id=$(app_id "$state" "$late_host2") && late2_record=$(record_of "$state" "$late_host2") || die 'find the second late hostname' "$state"
out=$(adm deploy "$late" --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1) || die 'deploy without the second hostname' "$out"
state=$(fake_state) || die 'read fake state after the hostname removal'
expect_eq 'the hostname removal writes the rule, the record and then the application' \
  "[[\"config_put\",\"$tunnel_id\"],[\"record_delete\",\"$late2_record\"],[\"app_delete\",\"$late2_id\"]]" \
  "$(jq -c --argjson n "$n" '[.writes[$n:][] | [.kind, .target]]' <<<"$state")"

# 10.3 Removing the late app deletes its applications, the taken over one included, and keeps the family policy that
# the Compose app still uses and the manual policy the taken over application had.
late_id=$(app_id "$state" "$late_host") || die 'find the late application' "$state"
out=$(adm remove "$late" --dry-run 2>&1) || die 'preview the removal of the late app' "$out"
note "$out"
expect_contains 'the removal preview says the taken over application goes' "$out" "$take_host: Kedgr stops publishing it, then deletes its Access application"
n=$(jq '.writes | length' <<<"$state")
out=$(adm remove "$late" 2>&1) || die 'remove the late app' "$out"
state=$(fake_state) || die 'read fake state after removing the late app'
expect_eq 'removing the late app deletes its two applications and no policy' \
  "$(jq -cn --arg a "$late_id" --arg b "$take_id" '[["app_delete",$a],["app_delete",$b]] | sort')" "$(access_writes "$state" "$n" | jq -c sort)"
settled_first "$state" "$n" || die 'the late app rules and records go before its applications' "$(jq -c --argjson n "$n" '.writes[$n:]' <<<"$state")"
pass 'the late app rules and records go before its applications'
expect_eq 'the manual policy survives its application' "$manual_policy" "$(jq -c --arg policy "$policy" '.access_policies[$policy]' <<<"$state")"
protected "$state" "$comp_host" 168h || die 'the Compose hostname keeps the family policy' "$state"
pass 'the Compose hostname keeps the family policy'
refuse_existing_fixture_name service "$late_service" || die 'the late service is gone'

# 10.4 An application and policy Kedgr adopted are released unchanged when the app goes. The application states the WARP
# setting, as Kedgr adopts only one whose settings it knows.
payload=$(jq -nc --arg name "manual-crew-$nonce" '{name:$name,decision:"allow",include:[{email:{email:"d@example.com"}}]}') || die 'encode the crew policy'
out=$(api POST policies "$payload") || die 'create the crew policy'
adopt_policy=$(jq -er '.result.id | select(length > 0)' <<<"$out") || die 'read the crew policy ID'
payload=$(jq -nc --arg name "manual-adopt-$nonce" --arg host "$adopt_host" --arg idp "$idp" --arg policy "$adopt_policy" \
  '{name:$name,type:"self_hosted",destinations:[{type:"public",uri:$host}],allowed_idps:[$idp],auto_redirect_to_identity:true,allow_authenticate_via_warp:false,session_duration:"168h",policies:[{id:$policy,precedence:1}]}') ||
  die 'encode the adopted application'
out=$(api POST apps "$payload") || die 'create the adopted application'
adopt_app=$(jq -er '.result.id | select(length > 0)' <<<"$out") || die 'read the adopted application ID'
extra_policy='        crew: {emails: [d@example.com]}'
late_hosts="$adopt_host" late_policy=crew
manifest | write_manifest || die 'publish the adopted hostname'
state=$(fake_state) || die 'read the seeded objects'
seeded() { jq -cS --arg a "$adopt_app" --arg p "$adopt_policy" '{app: .access_apps[$a], policy: .access_policies[$p]}' <<<"$1"; }
before_adopt=$(seeded "$state")
n=$(jq '.writes | length' <<<"$state")
out=$(adm deploy "$late" --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1) || die 'deploy the adopted hostname' "$out"
state=$(fake_state) || die 'read fake state after the adoption'
expect_eq 'the adoption writes no Access object' '[]' "$(access_writes "$state" "$n")"
jq -e --arg host "$adopt_host" --arg app "$adopt_app" '
  [.configs[.tunnels[0].id].ingress[] | select(.hostname == $host)] as $rules |
  ($rules | length == 1) and $rules[0].originRequest.access.audTag == [.access_apps[$app].aud]' <<<"$state" >/dev/null ||
  die 'the adopted application guards the hostname' "$state"
pass 'the adopted application guards the hostname'
out=$(adm remove "$late" --dry-run 2>&1) || die 'preview the release' "$out"
note "$out"
expect_contains 'the removal preview says the adopted application stays' "$out" \
  "$adopt_host: Kedgr releases the existing Access application; it stays in Cloudflare and still controls access"
n=$(jq '.writes | length' <<<"$state")
out=$(adm remove "$late" 2>&1) || die 'remove the app of the adopted hostname' "$out"
state=$(fake_state) || die 'read fake state after the release'
expect_eq 'the release writes no Access object' '[]' "$(access_writes "$state" "$n")"
expect_eq 'the adopted application and policy are unchanged' "$before_adopt" "$(seeded "$state")"

# 10.5 A failed application deletion stops the removal; after an agent restart and with the fault cleared, a retry deletes
# exactly that application.
late_hosts="$late_host" late_policy=family
manifest | write_manifest || die 'protect the late hostname again'
out=$(adm deploy "$late" --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1) || die 'deploy the late app again' "$out"
state=$(fake_state) || die 'read fake state before the failed cleanup'
late_id=$(app_id "$state" "$late_host") || die 'find the new late application' "$state"
fault DELETE apps 500 || die 'inject a failed application deletion'
code=0
out=$(adm remove "$late" 2>&1) || code=$?
if [ "$code" -eq 0 ]; then fail 'a failed application deletion fails the removal' "$out"; else pass 'a failed application deletion fails the removal'; fi
expect_contains 'the removal names the Access failure' "$out" 'Cloudflare Access update failed'
state=$(fake_state) || die 'read fake state after the failed cleanup'
jq -e --arg app "$late_id" --arg host "$late_host" '.access_apps[$app] != null and
  all(.configs[.tunnels[0].id].ingress[]; .hostname != $host) and all(.records["example.com"][]; .name != $host)' <<<"$state" >/dev/null ||
  die 'the failed cleanup keeps the application after its rule and record are gone' "$state"
pass 'the failed cleanup keeps the application after its rule and record are gone'
stop_agent || die 'stop the agent after the failed cleanup'
start_agent || die 'restart the agent after the failed cleanup'
clear_faults || die 'clear the failed deletion'
n=$(jq '.writes | length' <<<"$state")
out=$(adm remove "$late" 2>&1) || die 'retry the removal' "$out"
state=$(fake_state) || die 'read fake state after the retry'
expect_eq 'the retry deletes only the application left behind' "[[\"app_delete\",\"$late_id\"]]" \
  "$(jq -c --argjson n "$n" '[.writes[$n:][] | [.kind, .target]]' <<<"$state")"
refuse_existing_fixture_name service "$late_service" || die 'the late service is gone after the retry'

# 10.6 Destroying a disposable hosted environment deletes its application and policy, and leaves this environment's
# objects, the login method and its API token secret.
ea_dir=$(env_dir "$PROJECT" "$ea")
if [ -e "$ea_dir" ] || [ -e "$RUN/state-$PROJECT-$ea" ] || [ -e "$RUN/environments.d/$PROJECT-$ea.json" ]; then
  die 'reserve the disposable environment' "$PROJECT/$ea"
fi
for name in "$dis_service" "$ea_connector"; do
  refuse_existing_fixture_name service "$name" || die 'reserve a disposable service name' "$name"
done
ea_added=1
add_environment "$PROJECT" "$ea" || die 'add the disposable environment'
# add_environment rewrote the agent configuration, so point the agent at the fake again.
stop_agent || die 'stop the agent'
jq --arg url "http://$addr/client/v4" '.cloudflare_api_url = $url' "$RUN/agent.json" >"$RUN/agent.json.new" &&
  chmod 600 "$RUN/agent.json.new" && mv -f "$RUN/agent.json.new" "$RUN/agent.json" || die 'configure fake API again'
start_agent || die 'restart the agent with the disposable environment'
cat >"$ea_dir/kedgr.yml" <<YML || die 'write the disposable manifest'
project: $PROJECT
network: $PROJECT-$ea
ingress:
  cloudflare:
    account_id: $account
    api_token_secret: CF_API_TOKEN
    image: $pinned
    access:
      login: [onetimepin]
      policies:
        family: {emails: [a@example.com]}
apps:
  $dis:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        health: {test: ["CMD", "true"], interval: 2s, timeout: 2s, start_period: 1s, retries: 3}
        hostnames: [$dis_host]
        access: family
YML
ea_token_set=1
out=$(env_cmd "$PROJECT" "$ea" secret set CF_API_TOKEN <"$token_file" 2>&1) || die 'store the disposable token' "$out"
out=$(env_cmd "$PROJECT" "$ea" ingress apply 2>&1) || die 'apply ingress in the disposable environment' "$out"
out=$(env_cmd "$PROJECT" "$ea" deploy "$dis" --version v1 2>&1) || die 'deploy the disposable app' "$out"
ea_scope="kedgr:$PROJECT/$ea"
state=$(fake_state) || die 'read fake state in the disposable environment'
dis_id=$(jq -er --arg name "$ea_scope:app:$dis_host" '[.access_apps[] | select(.name == $name) | .id] | select(length == 1) | .[0]' <<<"$state") ||
  die 'the disposable hostname has its application' "$state"
dis_policy=$(jq -er --arg name "$ea_scope:policy:family" '[.access_policies[] | select(.name == $name) | .id] | select(length == 1) | .[0]' <<<"$state") ||
  die 'the disposable environment has its family policy' "$state"
# others STATE: every Access object of the account outside the disposable environment.
others() {
  jq -cS --arg scope "$ea_scope:" '{apps: [.access_apps[] | select(.name | startswith($scope) | not)],
    policies: [.access_policies[] | select(.name | startswith($scope) | not)], providers: .identity_providers}' <<<"$1"
}
kept=$(others "$state")
out=$(env_cmd "$PROJECT" "$ea" destroy --confirm "$PROJECT/$ea" --dry-run 2>&1) || die 'preview the destroy' "$out"
note "$out"
expect_contains 'the destroy preview says the application goes' "$out" "$dis_host: Kedgr stops publishing it, then deletes its Access application"
n=$(jq '.writes | length' <<<"$state")
out=$(env_cmd "$PROJECT" "$ea" destroy --confirm "$PROJECT/$ea" 2>&1) || die 'destroy the disposable environment' "$out"
ea_destroyed=1
state=$(fake_state) || die 'read fake state after the destroy'
expect_eq 'the destroy deletes the application, then the policy' "[[\"app_delete\",\"$dis_id\"],[\"policy_delete\",\"$dis_policy\"]]" "$(access_writes "$state" "$n")"
settled_first "$state" "$n" || die 'the destroy settles the rule and record first' "$(jq -c --argjson n "$n" '.writes[$n:]' <<<"$state")"
pass 'the destroy settles the rule and record first'
expect_eq 'the destroy leaves the other Access objects and the login method' "$kept" "$(others "$state")"
secrets=$(env_cmd "$PROJECT" "$ea" secret list --json) || die 'list the disposable secrets'
jq -e 'any(.[]; .name == "CF_API_TOKEN")' <<<"$secrets" >/dev/null || die 'the destroy keeps the API token secret' "$secrets"
pass 'the destroy keeps the API token secret'
refuse_existing_fixture_name service "$dis_service" || die 'the disposable app service is gone'
refuse_existing_fixture_name service "$ea_connector" || die 'the disposable connector is gone'

# 10.7 Removing managed ingress deletes the last application and the family policy after the rules and records, and keeps
# the login method, the released objects and the API token secret.
base_manifest | write_manifest || die 'write the manifest without ingress'
state=$(fake_state) || die 'read fake state before the ingress removal'
comp_id=$(app_id "$state" "$comp_host") || die 'find the Compose application' "$state"
out=$(adm ingress apply --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview the ingress removal' "$out"
note "$out"
expect_contains 'the ingress removal preview says the Compose application goes' "$out" "$comp_host: Kedgr stops publishing it, then deletes its Access application"
n=$(jq '.writes | length' <<<"$state")
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'remove managed ingress' "$out"
apply_attempted=''
state=$(fake_state) || die 'read fake state after the ingress removal'
expect_eq 'the ingress removal deletes the application, then the family policy' \
  "[[\"app_delete\",\"$comp_id\"],[\"policy_delete\",\"$family_id\"]]" "$(access_writes "$state" "$n")"
settled_first "$state" "$n" || die 'the ingress removal settles rules and records first' "$(jq -c --argjson n "$n" '.writes[$n:]' <<<"$state")"
pass 'the ingress removal settles rules and records first'
jq -e --arg scope "$scope:" --arg idp "$idp" --arg app "$adopt_app" '
  (.identity_providers | keys == [$idp]) and (.access_apps | keys == [$app]) and
  all(.access_policies[]; .name | startswith($scope) | not)' <<<"$state" >/dev/null || die 'only the login method and released objects remain' "$state"
pass 'only the login method and released objects remain'
expect_eq 'the released objects are unchanged' "$before_adopt" "$(seeded "$state")"
secrets=$(adm secret list --json) || die 'list secrets after the ingress removal'
jq -e 'any(.[]; .name == "CF_API_TOKEN")' <<<"$secrets" >/dev/null || die 'the ingress removal keeps the API token secret' "$secrets"
pass 'the ingress removal keeps the API token secret'
refuse_existing_fixture_name service "$connector" || die 'the connector is gone'
manifest | write_manifest || die 'restore the manifest for the cleanup'
finish
