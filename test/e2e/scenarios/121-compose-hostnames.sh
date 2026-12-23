#!/bin/bash
# Compose hostnames publish each project's container and reconcile their owned routes.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

nonce=$(openssl rand -hex 6) || exit 1
[ -n "$nonce" ] || exit 1
owner="$FIXTURE_ID.$nonce"
alpha="alpha-$nonce"
beta="beta-$nonce"
unstarted="unstarted-$nonce"
alpha_project="$PROJECT-$ENVN-$alpha"
beta_project="$PROJECT-$ENVN-beta-project-$nonce"
custom="$PROJECT-$ENVN-custom-$nonce"
alpha_host="$alpha.example.com"
beta_host="$beta.example.com"
unstarted_host="$unstarted.example.com"
repair_host="repair-$nonce.example.com"
connector="$PROJECT-$ENVN-ingress-connector"
client="$PROJECT-$ENVN-client-$nonce"
account="acct-$nonce"
repo="$REG/$PROJECT-$ENVN-ingress-$nonce/cloudflared"
tag="$repo:fake"
work=$(mktemp -d "$RUN/compose-hostnames.XXXXXX") || exit 1
token_file="$work/token"
cf_pid="$work/fakecloudflare.pid"
cf_log="$LOG/compose-hostnames-cloudflare.log"
agent_changed='' fake_started='' image_imported='' token_set='' apply_attempted='' apps_reserved=''
alpha_names=1
beta_name="$beta_host"
port=80

die() { fail "$1" "${2:-}"; finish; }
fake_state() { curl_local -fsS "http://$addr/_fake/state"; }

# A listing with warnings cannot prove absence.
listing() {
  local out
  if ! out=$("$@" 2>"$work/listing.err") || [ -s "$work/listing.err" ]; then
    cat "$work/listing.err" >&2
    return 1
  fi
  printf '%s\n' "$out"
}

manifest() {
  local app host
  cat <<YML || return 1
project: $PROJECT
network: $NETWORK
YML
  if [ "$1" = 1 ]; then
    cat <<YML || return 1
ingress:
  cloudflare:
    account_id: $account
    api_token_secret: CF_API_TOKEN
    image: $pinned
YML
  fi
  printf 'apps:\n' || return 1
  for app in "$alpha" "$beta" "$unstarted"; do
    cat <<YML || return 1
  $app:
    kind: compose
    file: $app.yml
    deploy: {verify: false}
YML
    if [ "$app" = "$beta" ]; then printf '    project_name: %s\n' "$beta_project" || return 1; fi
    if [ "${2:-1}" = 1 ]; then
      case $app in
        "$alpha")
          [ "$alpha_names" = 1 ] || continue
          host="$alpha_host" ;;
        "$beta") host="$beta_name" ;;
        *) host="$unstarted_host" ;;
      esac
      printf '    hostnames:\n      - {hostname: %s, service: web, port: %s}\n' "$host" "$port" || return 1
    fi
  done
}

# Only web's attachment counts; an attached sibling cannot publish a private web.
write_apps() {
  local mode=${1:-valid} app body
  for app in "$alpha" "$beta" "$unstarted"; do
    body=alpha
    [ "$app" != "$beta" ] || body=beta
    cat >"$MAN/$app.yml" <<YML || return 1
services:
  web:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    command:
      - /bin/sh
      - -ec
      - printf '%s\\n' $body > /usr/share/nginx/html/index.html && exec nginx -g 'daemon off;'
    labels: {kedgr.e2e.compose-hostnames: "$owner"}
YML
    if [ "$app" = "$beta" ]; then printf '    container_name: %s\n' "$custom" >>"$MAN/$app.yml" || return 1; fi
    if [ "$app" = "$alpha" ]; then
      case $mode in
        missing) sed -i 's/^  web:/  absent:/' "$MAN/$app.yml" || return 1 ;;
        private) printf '    networks: [private]\n  sibling:\n    image: %s/e2e/web@%s\n    networks: [env]\n' "$REG" "$WEB_V1_DIGEST" >>"$MAN/$app.yml" || return 1 ;;
        zero) printf '    deploy: {replicas: 0}\n' >>"$MAN/$app.yml" || return 1 ;;
      esac
    fi
    if [ "$app" != "$alpha" ] || [ "$mode" != private ]; then
      printf '    networks: [env]\n' >>"$MAN/$app.yml" || return 1
    fi
    cat >>"$MAN/$app.yml" <<'YML' || return 1
networks:
  private: {}
  env:
    external: true
    name: ${KEDGR_NETWORK}
YML
  done
}

read_route() {
  local state
  state=$(fake_state) || return 1
  jq -er --arg host "$1" '
    [.configs[.tunnels[0].id].ingress[] | select(.hostname == $host) | .service] |
    select(length == 1 and (.[0] | type == "string" and length > 0)) | .[0]' <<<"$state"
}

expect_body() {
  local url=$1 want=$2
  body_is() {
    local body
    body=$(d run --rm --name "$client" --label "kedgr.e2e.compose-hostnames=$owner" \
      --network "container:$conn_id" "$REG/e2e/web@$WEB_V1_DIGEST" wget -qO- "$url") || return 1
    [ "$body" = "$want" ]
  }
  wait_for "$want from stored route $url" body_is || die 'stored route returns its own app body' "$url"
  pass "$url returns $want from the connector namespace"
}

expect_absent() {
  local state status
  state=$(fake_state) || die 'read complete fake state for absence'
  jq -e --arg host "$1" '
    (.tunnels | type == "array") and (.configs | type == "object") and
    (.records["example.com"] | type == "array") and
    all(.configs[]; (.ingress | type == "array") and all(.ingress[]; .hostname != $host)) and
    all(.records["example.com"][]; .name != $host)' <<<"$state" >/dev/null || die 'hostname absent from rules and DNS' "$state"
  status=$(adm ingress status --json) || die 'read complete ingress status for absence'
  jq -e --arg host "$1" '(.routes | type == "array") and all(.routes[]; .hostname != $host)' <<<"$status" >/dev/null ||
    die 'hostname absent from stored route rows' "$status"
  pass "$1 has no rule, record or status row"
}

expect_published() {
  local host=$1 target=$2 state status url
  url=$(read_route "$host") || die 'read exactly one stored route' "$host"
  expect_eq "canonical target for $host" "$target" "$url"
  state=$(fake_state) || die 'read fake DNS state'
  jq -e --arg host "$host" '
    .tunnels[0].id as $id |
    [.records["example.com"][] | select(.name == $host)] |
    length == 1 and .[0].type == "CNAME" and .[0].proxied == true and .[0].content == ($id + ".cfargotunnel.com")' \
    <<<"$state" >/dev/null || die 'exact proxied CNAME targets the fixture tunnel' "$state"
  status=$(adm ingress status --json) || die 'read managed route status'
  jq -e --arg host "$host" --arg target "$target" '
    [.routes[] | select(.hostname == $host)] | length == 1 and .[0].target == $target and .[0].dns == "managed"' \
    <<<"$status" >/dev/null || die 'exact managed status row' "$status"
}

# Everything an apply that skips alpha must keep: its rule, its DNS record and its stored route.
alpha_routing() {
  local state status
  state=$(fake_state) || return 1
  status=$(adm ingress status --json) || return 1
  jq -ceS --arg host "$alpha_host" --argjson status "$status" '
    {rules: [.configs[.tunnels[0].id].ingress[] | select(.hostname == $host)],
     records: [.records["example.com"][] | select(.name == $host)],
     routes: [$status.routes[] | select(.hostname == $host)]} |
    select(all(.[]; length == 1))' <<<"$state"
}

history() { adm history "$1" --json | jq -ceS 'select(type == "array")'; }
release_id() { history "$1" | jq -er '[.[] | select(.id != null)][0].id | select(. > 0)'; }
project_containers() { listing d ps -a --filter "label=com.docker.compose.project=$1" --format '{{.ID}} {{.Names}} {{.State}}'; }
no_writes() {
  local state
  state=$(fake_state) || die 'read fake state before publication'
  jq -e '.tunnels == [] and .config_puts == 0 and .record_writes == 0' <<<"$state" >/dev/null || die 'no Cloudflare writes' "$state"
  pass 'Cloudflare has no tunnel, config PUT or DNS write'
}

refuse_deploy() {
  local reason=$1 dry out rc hist_before hist_after
  for dry in preview execution; do
    rc=0
    if [ "$dry" = preview ]; then
      hist_before=$(history "$alpha") || die 'read history before refused preview'
      out=$(adm deploy "$alpha" --dry-run --manifest-dir "$MAN" 2>&1) || rc=$?
      hist_after=$(history "$alpha") || die 'read history after refused preview'
      expect_eq 'refused preview preserves history' "$hist_before" "$hist_after"
    else
      out=$(adm deploy "$alpha" --manifest-dir "$MAN" 2>&1) || rc=$?
    fi
    [ "$rc" -ne 0 ] || die "$dry refuses the invalid published service" "$out"
    expect_contains "$dry gives the fixed refusal" "$out" "$reason"
  done
}

cleanup_fail() { printf '  FAIL cleanup: %s\n' "$1"; [ -z "${2:-}" ] || detail_block "$2"; code=1; }
connector_tasks_gone() {
  local inventory
  inventory=$(container_image_inventory) && jq -e --arg image "$1" 'all(.[]; .ImageID != $image)' <<<"$inventory" >/dev/null
}
cleanup() {
  local code=$? out image app containers project ids
  local -a owned_ids
  if [ -n "$apply_attempted" ]; then
    curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || cleanup_fail 'clear fake failure'
    if ! manifest 0 0 | write_manifest; then
      cleanup_fail 'write the manifest without ingress'
    elif ! out=$(adm ingress apply --manifest-dir "$MAN" 2>&1); then
      cleanup_fail 'remove managed ingress' "$out"
    fi
    refuse_existing_fixture_name service "$connector" || cleanup_fail 'confirm connector service is gone'
  fi
  if [ -n "$apps_reserved" ]; then
    for app in "$alpha" "$beta"; do
      project="$alpha_project"
      [ "$app" != "$beta" ] || project="$beta_project"
      if ! ids=$(listing d ps -aq --filter "label=com.docker.compose.project=$project"); then
        cleanup_fail "list $app for ownership"
        continue
      fi
      if [ -n "$ids" ]; then
        mapfile -t owned_ids <<<"$ids"
        # This marker was installed by write_apps, before any deployment.
        if ! out=$(d inspect "${owned_ids[@]}") || ! jq -e --arg owner "$owner" \
          'all(.[]; .Config.Labels["kedgr.e2e.compose-hostnames"] == $owner)' <<<"$out" >/dev/null; then
          cleanup_fail "refuse to remove unowned $app containers"
          continue
        fi
      fi
      if ! out=$(adm remove "$app" 2>&1); then
        [[ "$out" == *'app is not deployed'* ]] || cleanup_fail "remove $app" "$out"
      fi
    done
    for app in "$alpha_project" "$beta_project"; do
      containers=$(project_containers "$app") || { cleanup_fail 'list remaining project containers'; continue; }
      [ -z "$containers" ] || cleanup_fail 'project containers remain' "$containers"
      for suffix in default private; do
        refuse_existing_fixture_name network "${app}_$suffix" || cleanup_fail 'project network remains'
      done
    done
  fi
  if [ -n "$token_set" ]; then
    out=$(adm secret rm CF_API_TOKEN 2>&1) || cleanup_fail 'remove CF_API_TOKEN' "$out"
  fi
  if [ -n "$fake_started" ]; then stop_proc "$cf_pid" "$CF_BIN" || cleanup_fail 'stop fake Cloudflare'; fi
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
  rm -f "$token_file" "$work/connector.tar" "$work/stage/usr/local/bin/cloudflared" "$cf_pid" "$work/listing.err" || cleanup_fail 'delete fixture files'
  if [ -d "$work/stage" ]; then
    rmdir "$work/stage/usr/local/bin" "$work/stage/usr/local" "$work/stage/usr" "$work/stage" || cleanup_fail 'remove staging directories'
  fi
  rmdir "$work" || cleanup_fail 'remove fixture directory'
  exit "$code"
}
trap cleanup EXIT

# Reserve every fixed or derived name before granting cleanup ownership.
refuse_existing_fixture_name service "$connector" || die 'reserve connector name'
for name in "$alpha_project-web-1" "$custom" "$client"; do
  containers=$(listing d ps -a --format '{{.Names}}') || die 'list existing containers'
  if grep -Fxq -- "$name" <<<"$containers"; then die 'refuse occupied fixture container' "$name"; fi
done
for project in "$alpha_project" "$beta_project" "$PROJECT-$ENVN-$unstarted"; do
  containers=$(project_containers "$project") || die 'list existing project containers'
  [ -z "$containers" ] || die 'refuse occupied Compose project' "$containers"
  for suffix in default private; do
    refuse_existing_fixture_name network "${project}_$suffix" || die 'reserve project network'
  done
done
for app in "$alpha" "$beta" "$unstarted"; do
  hist=$(history "$app") || die 'read fixture release history'
  [ "$hist" = '[]' ] || die 'refuse existing app history' "$hist"
done
apps_reserved=1
images=$(listing d images --format '{{.Repository}}:{{.Tag}}') || die 'list existing images'
if grep -Fxq -- "$tag" <<<"$images"; then die 'reserve connector image tag'; fi
secrets=$(adm secret list --json) || die 'list existing secrets'
jq -e 'type == "array" and all(.[]; (.name | type == "string") and .name != "CF_API_TOKEN" and .name != "TUNNEL_TOKEN")' <<<"$secrets" >/dev/null || die 'reserve Cloudflare secrets'

mkdir -p "$work/stage/usr/local/bin" || die 'make connector staging directory'
install -m 755 "$CFD_BIN" "$work/stage/usr/local/bin/cloudflared" || die 'stage connector'
tar -C "$work/stage" -cf "$work/connector.tar" usr/local/bin/cloudflared || die 'archive connector'
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.ingress=$owner" "$work/connector.tar" "$tag" >/dev/null || die 'import connector'
image_imported=1
d push "$tag" >"$LOG/compose-hostnames-connector-push.log" || die 'push connector'
pinned=$(d image inspect "$tag" | jq -er --arg prefix "$repo@sha256:" '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die 'pin connector digest'
[ -n "$pinned" ] || die 'empty connector digest'
openssl rand -hex 32 >"$token_file" || die 'create fake token'
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$account" -token-file "$token_file" -zones example.com || die 'spawn fake Cloudflare'
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for 'fake Cloudflare serving line' grep -Eq "$serving" "$cf_log" || die 'start fake Cloudflare'
addr=$(sed -En "s/$serving/\1/p" "$cf_log") || die 'read fake Cloudflare address'
if [ -z "$addr" ] || [ "$(wc -l <<<"$addr")" -ne 1 ]; then die 'expected one fake Cloudflare address'; fi
agent_changed=1
stop_agent || die 'stop agent'
jq --arg url "http://$addr/client/v4" '.cloudflare_api_url = $url' "$RUN/agent.json" >"$RUN/agent.json.new" || die 'configure fake API'
chmod 600 "$RUN/agent.json.new" || die 'set agent config permissions'
mv -f "$RUN/agent.json.new" "$RUN/agent.json" || die 'install agent config'
start_agent || die 'restart agent'
# Token setup uses the existing manifest shape; the first preview exercises the new key.
manifest 1 0 | write_manifest || die 'write token setup manifest'
write_apps || die 'write Compose files'
out=$(adm secret set CF_API_TOKEN --manifest-dir "$MAN" <"$token_file" 2>&1) || die 'store fake Cloudflare token' "$out"
token_set=1
manifest 1 | write_manifest || die 'write hostname manifest'

# 1-2. Slice 3 supplies these fixed preflight refusals, before publication is wired.
for mode in missing private zero; do
  write_apps "$mode" || die 'write invalid Compose fixture'
  case $mode in
    missing) reason='published Compose service is not defined' ;;
    private) reason='published Compose service must join the shared network' ;;
    zero) reason='published Compose service must have at least one replica' ;;
  esac
  refuse_deploy "$reason"
  containers=$(project_containers "$alpha_project") || die 'list refused project'
  expect_eq 'refused deploy created no containers' '' "$containers"
  for suffix in default private; do
    refuse_existing_fixture_name network "${alpha_project}_$suffix" || die 'refused deploy created a project network'
  done
  hist=$(history "$alpha") || die 'read refused app history'
  jq -e 'all(.[]; .id == null)' <<<"$hist" >/dev/null || die 'refused deploy applied no release' "$hist"
  no_writes
  [ "$E2E_FAILS" -eq 0 ] || finish
done
write_apps || die 'restore valid Compose files'

# 3. Slice 4 supplies the held-publication note and one warning for web.
warning='role web: hostnames not published: managed ingress is not applied; run ingress apply'
before=$(history "$alpha") || die 'read history before preview'
out=$(adm deploy "$alpha" --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview held publication' "$out"
expect_contains 'preview explains held publication' "$out" "$warning"
expect_contains 'preview names the held hostname' "$out" "$alpha_host"
after=$(history "$alpha") || die 'read history after preview'
expect_eq 'preview preserves history' "$before" "$after"
out=$(adm deploy "$alpha" --manifest-dir "$MAN" --json) || die 'deploy alpha before ingress'
jq -e --arg step "$warning" '[.checks[] | select(.check == "ingress")] == [{role:"web", check:"ingress", status:"warn", step:$step}]' <<<"$out" >/dev/null || die 'exactly one held warning' "$out"
release=$(release_id "$alpha") || die 'alpha has no release'
[ -n "$release" ] || die 'empty alpha release'
no_writes

# 4. Preview and apply only the deployed app's route.
out=$(adm ingress apply --dry-run --manifest-dir "$MAN" --json) || die 'preview ingress apply'
jq -e --arg host "$alpha_host" --arg target "http://$alpha_project-web-1:80" '
  [.ingress.changes[] | select(.hostname == $host)] | length == 1 and .[0].target == $target and .[0].route == "add" and .[0].dns == "add"' <<<"$out" >/dev/null || die 'preview adds canonical route and DNS' "$out"
no_writes
apply_attempted=1
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply ingress' "$out"
expect_published "$alpha_host" "http://$alpha_project-web-1:80"
expect_absent "$unstarted_host"

# 5-6. The API's URLs, never a reconstructed request target, prove isolation.
before=$(history "$beta") || die 'read beta history before preview'
out=$(adm deploy "$beta" --dry-run --manifest-dir "$MAN" 2>&1) || die 'preview beta publication' "$out"
expect_contains 'beta preview names hostname' "$out" "$beta_host"
expect_contains 'beta preview names custom target' "$out" "http://$custom:80"
after=$(history "$beta") || die 'read beta history after preview'
expect_eq 'beta preview preserves history' "$before" "$after"
out=$(adm deploy "$beta" --manifest-dir "$MAN" 2>&1) || die 'deploy beta' "$out"
expect_published "$alpha_host" "http://$alpha_project-web-1:80"
expect_published "$beta_host" "http://$custom:80"
status=$(adm ingress status --json) || die 'read both managed routes'
jq -e '(.routes | length) == 2 and all(.routes[]; .dns == "managed")' <<<"$status" >/dev/null || die 'exactly two managed rows' "$status"
conn_id=$(listing d ps -q --filter "label=com.docker.swarm.service.name=$connector" --filter status=running) || die 'find connector task'
if [ -z "$conn_id" ] || [ "$(wc -l <<<"$conn_id")" -ne 1 ]; then die 'expected one running connector'; fi
d exec "$conn_id" cloudflared tunnel --metrics 127.0.0.1:20241 ready || die 'connector is not ready'
alpha_url=$(read_route "$alpha_host") || die 'read alpha route'
beta_url=$(read_route "$beta_host") || die 'read beta route'
expect_body "$alpha_url" alpha
expect_body "$beta_url" beta

# 7. Slice 3's refusal must preserve an already serving container and release.
before=$(project_containers "$alpha_project") || die 'capture alpha container'
if [ -z "$before" ] || [ "$(wc -l <<<"$before")" -ne 1 ]; then die 'expected one alpha container'; fi
[[ "$before" == *' running' ]] || die 'alpha must be running' "$before"
release=$(release_id "$alpha") || die 'capture serving release'
state_before=$(fake_state | jq -cS .) || die 'capture serving routes'
write_apps zero || die 'write scale-to-zero fixture'
# Slice 3 supplies the fixed refusal.
refuse_deploy 'published Compose service must have at least one replica'
after=$(project_containers "$alpha_project") || die 'read alpha after refusal'
expect_eq 'same alpha container remains running' "$before" "$after"
new_release=$(release_id "$alpha") || die 'read release after refusal'
expect_eq 'refusal preserves applied release' "$release" "$new_release"
state_after=$(fake_state | jq -cS .) || die 'read routes after refusal'
expect_eq 'refusal preserves routes, DNS and write counts' "$state_before" "$state_after"
expect_body "$alpha_url" alpha
write_apps || die 'restore replica count'

# 8. A post-readiness PUT failure keeps the new release and permits repair.
beta_name="$repair_host"
manifest 1 | write_manifest || die 'write repair hostname'
old_release=$(release_id "$beta") || die 'capture beta release before failure'
state=$(fake_state) || die 'read tunnel ID'
tunnel=$(jq -er '.tunnels | select(length == 1) | .[0].id | select(length > 0)' <<<"$state") || die 'expected one tunnel'
payload=$(jq -nc --arg prefix "/accounts/$account/cfd_tunnel/$tunnel/configurations" '{method:"PUT", prefix:$prefix, status:503}') || die 'build failure injection'
curl_local -fsS -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/fail" >/dev/null || die 'inject config PUT failure'
rc=0
out=$(adm deploy "$beta" --manifest-dir "$MAN" 2>&1) || rc=$?
[ "$rc" -ne 0 ] || die 'publication failure must fail deploy' "$out"
expect_contains 'late failure reports failed state' "$out" 'state: failed'
new_release=$(release_id "$beta") || die 'read retained beta release'
[ "$new_release" != "$old_release" ] || die 'late failure must retain the new release'
containers=$(project_containers "$beta_project") || die 'list retained beta project'
if [ -z "$containers" ] || [[ "$containers" != *' running' ]]; then die 'beta must remain running' "$containers"; fi
curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || die 'clear config PUT failure'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'repair publication with released operation lock' "$out"
expect_published "$repair_host" "http://$custom:80"
expect_absent "$beta_host"
beta_url=$(read_route "$repair_host") || die 'read repaired URL'
expect_body "$beta_url" beta

# A stopped published container skips only its own app: the other app is applied, and a later apply takes the app back.
skipped="app $alpha is skipped: service web has no running container on the shared network; its hostnames are not updated. Start it or deploy the app, then run kedgr ingress apply again"
routing=$(alpha_routing) || die 'capture alpha routing'
d stop "$alpha_project-web-1" >/dev/null || die 'stop the published alpha container'
beta_name="$beta_host"
manifest 1 | write_manifest || die 'write beta hostname change'
out=$(adm ingress apply --dry-run --manifest-dir "$MAN" --json) || die 'preview ingress apply with alpha down' "$out"
jq -e --arg note "$skipped" --arg host "$alpha_host" '.ingress.notes == [$note] and all(.ingress.changes[]; .hostname != $host)' <<<"$out" >/dev/null || die 'preview skips alpha' "$out"
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply ingress with alpha down' "$out"
expect_contains 'apply names the skipped app and service' "$out" "$skipped"
after=$(alpha_routing) || die 'read alpha routing after the skip'
expect_eq 'the skipped app keeps its rule, record and route' "$routing" "$after"
expect_published "$beta_host" "http://$custom:80"
expect_absent "$repair_host"
d start "$alpha_project-web-1" >/dev/null || die 'start the published alpha container'
beta_name="$repair_host"
manifest 1 | write_manifest || die 'restore beta hostname'
out=$(adm ingress apply --dry-run --manifest-dir "$MAN" --json) || die 'preview ingress apply with alpha back' "$out"
jq -e '.ingress | has("notes") | not' <<<"$out" >/dev/null || die 'preview skips no app' "$out"
# The rule is written and its record fails. The rule stays Kedgr's, so removing beta deletes it in step 10.
curl_local -fsS -X POST -H 'Content-Type: application/json' -d '{"method":"POST","prefix":"/zones/","status":503}' "http://$addr/_fake/fail" >/dev/null || die 'inject DNS create failure'
if out=$(adm ingress apply --manifest-dir "$MAN" 2>&1); then die 'a failed DNS create must fail ingress apply' "$out"; fi
expect_contains 'failed DNS create reports the publish failure' "$out" 'ingress publish failed'
curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || die 'clear DNS create failure'
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1) || die 'apply ingress with alpha back' "$out"
expect_not_contains 'apply skips no app' "$out" 'is skipped'
expect_published "$alpha_host" "http://$alpha_project-web-1:80"
expect_published "$repair_host" "http://$custom:80"

# 9. Slice 2 supplies the service:port diff; Slice 4 removes the last hostname.
port=81
manifest 1 | write_manifest || die 'write port change'
before=$(history "$alpha") || die 'read history before port preview'
out=$(adm deploy "$alpha" --dry-run --diff --manifest-dir "$MAN" 2>&1) || die 'preview hostname port diff' "$out"
expect_contains 'port diff identifies the hostname and service change' "$out" "- $alpha_host: web:80"$'\n'"    + $alpha_host: web:81"
after=$(history "$alpha") || die 'read history after port preview'
expect_eq 'port preview preserves release history' "$before" "$after"
port=80
alpha_names=0
manifest 1 | write_manifest || die 'remove last alpha hostname'
out=$(adm deploy "$alpha" --manifest-dir "$MAN" 2>&1) || die 'deploy alpha without hostnames' "$out"
expect_absent "$alpha_host"
expect_published "$repair_host" "http://$custom:80"
expect_body "$beta_url" beta

# 10. Slice 5 supplies the Compose removal route and DNS actions.
state_before=$(fake_state | jq -cS .) || die 'read state before removal preview'
out=$(adm remove "$beta" --dry-run 2>&1) || die 'preview beta removal' "$out"
expect_contains 'remove preview reconciles route and DNS' "$out" "$repair_host: route remove, DNS remove"
state_after=$(fake_state | jq -cS .) || die 'read state after removal preview'
expect_eq 'removal preview makes no Cloudflare writes' "$state_before" "$state_after"
out=$(adm remove "$beta" 2>&1) || die 'remove beta' "$out"
expect_absent "$repair_host"
containers=$(project_containers "$beta_project") || die 'list removed beta project'
expect_eq 'beta project containers are gone' '' "$containers"

finish
