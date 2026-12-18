#!/bin/bash
# 138-cloudflare-lifecycle exercises environment status without checkout or OAuth,
# managed credential health in doctor and monitoring (active, near-expiry, disabled,
# unavailable), and post-logout agent independence. (Steps 2-rotate through 9 for
# rotation, retirement, --mark-retired and disconnect come in parts 2 and 3.)
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

nonce=$(openssl rand -hex 6)
owner="$FIXTURE_ID.$nonce"
acct_id="acct-life-$nonce"
client_id="000000000000000000000000000000a1"
app="web"
service="$PROJECT-$ENVN-$app-main"
connector="$PROJECT-$ENVN-ingress-connector"
repo="$REG/$PROJECT-$ENVN-cflife-$nonce/cloudflared"
tag="$repo:fake"

work=$(mktemp -d "$RUN/cf-life.XXXXXX") || exit 1
empty_dir="$work/empty"
checkout="$work/checkout"
mkdir -p "$empty_dir" "$checkout/.kedgr" || exit 1
manual_file="$work/manual-token"
cf_pid="$RUN/fakecloudflare-138.pid"
cf_log="$LOG/fakecloudflare-138.log"

login_pid=""
fake_started=""
agent_changed=""
state_moved=""
web_deployed=""
ingress_applied=""
image_imported=""

die() { fail "$1" "${2:-}"; finish; }

connector_tasks_gone() {
  local inventory
  inventory=$(container_image_inventory) &&
    jq -e --arg image "$1" 'all(.[]; .ImageID != $image)' <<<"$inventory" >/dev/null
}

cleanup() {
  local code=$? out image
  if [ -n "$login_pid" ] && kill -0 "$login_pid" 2>/dev/null; then
    kill -TERM "$login_pid" 2>/dev/null || :
    wait "$login_pid" 2>/dev/null || :
  fi
  if [ -n "$ingress_applied" ]; then
    base_manifest | write_manifest >/dev/null 2>&1 || :
    adm ingress apply --manifest-dir "$MAN" >/dev/null 2>&1 || :
  fi
  if [ -n "$web_deployed" ]; then
    adm remove "$app" >/dev/null 2>&1 || :
  fi
  if [ -n "$state_moved" ] && [ -d "$RUN/state.live" ]; then
    stop_agent >/dev/null 2>&1 || :
    rm -rf "$RUN/state"
    mv "$RUN/state.live" "$RUN/state" || :
  fi
  if [ -n "$fake_started" ]; then
    stop_proc "$cf_pid" "$CF_BIN" || :
  fi
  if [ -n "$agent_changed" ]; then
    stop_agent >/dev/null 2>&1 || :
    write_agent_config >/dev/null 2>&1 || :
    start_agent >/dev/null 2>&1 || :
  fi
  if [ -n "$image_imported" ]; then
    if out=$(d image inspect "$tag" 2>/dev/null) &&
       image=$(jq -er --arg owner "$owner" '.[0] | select(.Config.Labels["kedgr.e2e.cflife"] == $owner) | .Id' <<<"$out" 2>/dev/null); then
      if wait_for 'connector task containers removed' connector_tasks_gone "$image"; then
        d image rm "$tag" >/dev/null 2>&1 || :
      fi
    fi
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT

# 1. Start the real single-node Swarm agent, fake Cloudflare, and fake connector;
#    connect the environment, apply ingress, and deploy an application.
refuse_existing_fixture_name service "$service" || die "reserve web service name"
refuse_existing_fixture_name service "$connector" || die "reserve connector service name"
images=$(d images --format '{{.Repository}}:{{.Tag}}') || die "list existing images"
if grep -Fxq -- "$tag" <<<"$images"; then die "reserve connector image tag" "$tag already exists"; fi

mkdir -p "$work/stage/usr/local/bin" || die "create connector stage dir"
install -m 755 "$CFD_BIN" "$work/stage/usr/local/bin/cloudflared" || die "install fake cloudflared"
tar -C "$work/stage" -cf "$work/connector.tar" usr/local/bin/cloudflared || die "pack connector tar"
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.cflife=$owner" "$work/connector.tar" "$tag" >/dev/null || die "import connector image"
image_imported=1
d push "$tag" >"$LOG/cflife-138-push.log" || die "push connector image"
pinned=$(d image inspect "$tag" | jq -er --arg prefix "$repo@sha256:" \
  '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die "read pinned connector digest"

(umask 077; openssl rand -hex 24 >"$manual_file") || die "create manual fake token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$acct_id" -token-file "$manual_file" -zones life.example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "lifecycle fake ready" grep -Eq "$serving" "$cf_log" || die "start lifecycle fake"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | head -n 1)
[ -n "$addr" ] || die "read lifecycle fake address"

cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure lifecycle OAuth runtime"

stop_agent || die "stop agent before configuring fake Cloudflare"
cp -a "$RUN/state" "$RUN/state.live" || die "backup live state"
state_moved=1
agent_changed=1
jq --arg url "http://$addr/client/v4" '.cloudflare_api_url = $url' "$RUN/agent.json" >"$RUN/agent.json.new" || die "update agent.json"
chmod 600 "$RUN/agent.json.new"
mv -f "$RUN/agent.json.new" "$RUN/agent.json"
start_agent >/dev/null || die "start agent with fake Cloudflare"
pass "agent running with fake Cloudflare"

cfg="$work/config.json"
cp "$RUN/admin.json" "$cfg" || die "copy CLI config"
chmod 600 "$cfg"

cat <<YML >"$checkout/.kedgr/kedgr.yml"
project: $PROJECT
network: $NETWORK
ingress:
  cloudflare:
    account_id: $acct_id
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $PROJECT-life-$nonce
    image: $pinned
apps:
  $app:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        health: {test: ["CMD", "true"], interval: 2s, timeout: 2s, start_period: 1s, retries: 3}
        hostnames:
          - app.life.example.com
YML

out=$("$CF_CLI_BIN" context link --config "$cfg" --manifest-dir "$checkout" 2>&1); code=$?
expect_code "link lifecycle checkout" 0 "$code" "$out"

"$CF_CLI_BIN" cloudflare login --permissions dns --no-browser --json >"$work/login.out" 2>"$work/login.err" </dev/null &
login_pid=$!
wait_for "lifecycle login start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/' "$work/login.err" || die "capture lifecycle start link"
start=$(grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/login.err" | head -n 1)
cb_host=${start#http://}; cb_host=${cb_host%%/*}
payload=$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a "$acct_id" '{
  client_id: $cid,
  grant_id: "grant-138",
  redirect_uri: $cb,
  scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
  accounts: [$a],
  account_fixtures: [{id: $a, name: "Lifecycle account"}],
  zone_fixtures: [{account_id: $a, name: "life.example.com"}]
}') || die "build lifecycle fixtures"
curl_local -f -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/oauth" >/dev/null || die "configure lifecycle fake"
cb_status=$(curl_local -s -L -o "$work/cb.out" -w '%{http_code}' "$start") || die "complete lifecycle login callback"
expect_eq "lifecycle login callback HTTP 200" "200" "$cb_status"
wait "$login_pid"; code=$?; login_pid=""
expect_code "lifecycle login succeeds" 0 "$code" "$(cat "$work/login.out")$(cat "$work/login.err")"

out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$cfg" --confirm "$PROJECT/$ENVN" --json 2>"$work/conn.err"); code=$?
expect_code "connect lifecycle environment succeeds" 0 "$code" "$out$(cat "$work/conn.err")"
if jq -e '.outcome_state == "connected" and .credential_confirmed == true' <<<"$out" >/dev/null; then
  pass "lifecycle environment connected with managed credential"
else
  fail "lifecycle connect outcome" "$out"
fi

web_deployed=1
out=$(adm deploy "$app" --version "$WEB_V1_DIGEST" --manifest-dir "$checkout/.kedgr" 2>&1); code=$?
expect_code "deploy web v1 on connected environment" 0 "$code" "$out"
ingress_applied=1
out=$(adm ingress apply --manifest-dir "$checkout/.kedgr" 2>&1); code=$?
expect_code "apply managed ingress with managed credential" 0 "$code" "$out"

ing_before=$(adm ingress status --json) || die "ingress status before checkout removal"
tun_id_before=$(jq -er '.tunnel.id' <<<"$ing_before") || die "tunnel ID before"
conn_svc_before=$(d service inspect "$connector" --format '{{.ID}}') || die "connector ID before"
app_svc_before=$(d service inspect "$service" --format '{{.ID}}') || die "app service ID before"
[ -n "$tun_id_before" ] && [ -n "$conn_svc_before" ] && [ -n "$app_svc_before" ] || die "missing recorded infrastructure IDs"
pass "recorded stable tunnel, connector, and service identities"

# 2 (status part). Remove checkout entirely; run status --context (text and JSON) from empty dir.
rm -rf "$checkout"
cd "$empty_dir" || die "enter empty directory"

st_json=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$cfg" --json 2>"$work/st-json.err"); code=$?
expect_code "status --context --json succeeds without checkout" 0 "$code" "$st_json$(cat "$work/st-json.err")"
child_id=$(jq -er '.current.id' <<<"$st_json") || die "read active managed token ID"
if jq -e --arg p "$PROJECT" --arg e "$ENVN" --arg a "$acct_id" '
  .project == $p and .environment == $e and
  .authentication == "managed" and .management == "managed" and
  .provider_verification == "verified" and
  .current.account_id == $a and
  (.verified_permissions | index("tunnel:write") != null and index("dns:write") != null) and
  ((.unchecked_permissions // []) | length == 0)
' <<<"$st_json" >/dev/null; then
  pass "status --context --json reports verified managed credential without checkout"
else
  fail "status --context --json content" "$st_json"
fi

st_text=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$cfg" 2>"$work/st-text.err"); code=$?
expect_code "status --context text succeeds without checkout" 0 "$code" "$st_text$(cat "$work/st-text.err")"
if grep -q "Authentication managed" <<<"$st_text" && grep -q "Management     managed" <<<"$st_text" && grep -q "$child_id" <<<"$st_text"; then
  pass "status --context text reports managed authentication, management state, and token ID"
else
  fail "status --context text content" "$st_text"
fi

# 2 (rotate) through 9 (rotation, retirement failures, protected 2-approval flow,
# --mark-retired, and disconnect) will be added here in Slice B7 parts 2 and 3.

# 10. Doctor and monitoring against active, near-expiry, disabled, and unavailable
#     fixture credentials, waiting for observed check events (never sleeps).
check_monitor_state() {
  local want_state=$1 want_substr=${2:-} rows
  rows=$(adm checks --json 2>/dev/null) || return 1
  jq -e --arg st "$want_state" --arg sub "$want_substr" '
    any(.[]; .name == "cloudflare_token" and .state == $st and ($sub == "" or (.detail | contains($sub))))
  ' <<<"$rows" >/dev/null
}

wait_for "monitor observes active cloudflare_token check" check_monitor_state "ok" "accepted" || die "monitor did not observe ok cloudflare_token"
pass "monitoring observed active managed cloudflare_token check"

doc_active=$(adm doctor --json 2>"$work/doc-active.err"); code=$?
expect_code "doctor --json with active managed credential" 0 "$code" "$doc_active$(cat "$work/doc-active.err")"
if jq -e 'any(.checks[]; .name == "cloudflare_token" and .ok == true and .detail == "accepted")' <<<"$doc_active" >/dev/null; then
  pass "doctor reports active unlimited managed credential as accepted"
else
  fail "doctor active managed credential" "$doc_active"
fi

# Near-expiry (5 days out): doctor warns with managed rotate guidance.
near_exp=$(date -u -d '+5 days' '+%Y-%m-%dT%H:%M:%SZ')
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a "$acct_id" --arg id "$child_id" --arg exp "$near_exp" '{
    client_id: $cid,
    grant_id: "grant-138-patch",
    redirect_uri: $cb,
    scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
    accounts: [$a],
    token_fixtures: [{account_id: $a, id: $id, status: "active", expires_on: $exp}]
  }')" "http://$addr/_fake/oauth" >/dev/null || die "set near expiry on managed token"

doc_near=$(adm doctor --json 2>"$work/doc-near.err"); code=$?
expect_code "doctor --json with near-expiry managed credential" 0 "$code" "$doc_near$(cat "$work/doc-near.err")"
if jq -e --arg ctx "$PROJECT/$ENVN" '
  any(.checks[]; .name == "cloudflare_token" and .ok == false and
    (.detail | startswith("expires in ")) and
    (.detail | contains("kedgr cloudflare rotate --context " + $ctx)))
' <<<"$doc_near" >/dev/null; then
  pass "doctor warns on near-expiry managed credential with rotate --context guidance"
else
  fail "doctor near-expiry managed credential" "$doc_near"
fi

# Disabled credential: doctor reports refusal with managed rotate guidance.
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a "$acct_id" --arg id "$child_id" '{
    client_id: $cid,
    grant_id: "grant-138-patch",
    redirect_uri: $cb,
    scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
    accounts: [$a],
    token_fixtures: [{account_id: $a, id: $id, status: "disabled"}]
  }')" "http://$addr/_fake/oauth" >/dev/null || die "disable managed token"

doc_dis=$(adm doctor --json 2>"$work/doc-dis.err"); code=$?
expect_code "doctor --json with disabled managed credential" 0 "$code" "$doc_dis$(cat "$work/doc-dis.err")"
if jq -e --arg ctx "$PROJECT/$ENVN" '
  any(.checks[]; .name == "cloudflare_token" and .ok == false and
    (.detail | startswith("refused: ")) and
    (.detail | contains("kedgr cloudflare rotate --context " + $ctx)))
' <<<"$doc_dis" >/dev/null; then
  pass "doctor reports disabled managed credential with rotate --context guidance"
else
  fail "doctor disabled managed credential" "$doc_dis"
fi

# Restore active unlimited credential and arm 503 outage on tokens_verify.
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a "$acct_id" --arg id "$child_id" '{
    client_id: $cid,
    grant_id: "grant-138-patch",
    redirect_uri: $cb,
    scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
    accounts: [$a],
    token_fixtures: [{account_id: $a, id: $id, status: "active", expires_on: ""}]
  }')" "http://$addr/_fake/oauth" >/dev/null || die "restore active managed token"

curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -cn --arg a "$acct_id" '{operation:"tokens_verify", account_id:$a, phase:"before", mode:"status", status:503}')" \
  "http://$addr/_fake/faults" >/dev/null || die "arm 503 verify outage"

doc_unavail=$(adm doctor --json 2>"$work/doc-unavail.err"); code=$?
expect_code "doctor --json with unavailable Cloudflare verify" 0 "$code" "$doc_unavail$(cat "$work/doc-unavail.err")"
if jq -e '
  any(.checks[]; .name == "cloudflare_token" and .ok == false and
    (.detail | startswith("could not be asked: ")) and
    (.detail | contains("refused:") | not))
' <<<"$doc_unavail" >/dev/null; then
  pass "doctor reports unavailable Cloudflare verify without treating it as refusal"
else
  fail "doctor unavailable verify" "$doc_unavail"
fi

doc_ok=$(adm doctor --json 2>"$work/doc-ok.err"); code=$?
expect_code "doctor --json recovers after outage clears" 0 "$code" "$doc_ok$(cat "$work/doc-ok.err")"
if jq -e 'any(.checks[]; .name == "cloudflare_token" and .ok == true and .detail == "accepted")' <<<"$doc_ok" >/dev/null; then
  pass "doctor recovers to accepted once Cloudflare verify answers again"
else
  fail "doctor recovery after outage" "$doc_ok"
fi

# 11. Log out locally; verify offline status marks writes unchecked and repeat
#     deployment, ingress reads, and doctor checks with zero OAuth calls.
out=$("$CF_CLI_BIN" cloudflare logout --json 2>"$work/logout.err"); code=$?
expect_code "local Cloudflare logout succeeds" 0 "$code" "$out$(cat "$work/logout.err")"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset fake calls before post-logout checks"

st_offline=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$cfg" --json 2>"$work/st-off.err"); code=$?
expect_code "offline status --context succeeds without checkout or OAuth" 0 "$code" "$st_offline$(cat "$work/st-off.err")"
if jq -e '
  .authentication == "managed" and .management == "managed" and
  .provider_verification == "unchecked_offline" and
  (.verified_permissions | index("tunnel:read") != null and index("tunnel:write") == null and index("dns:write") == null) and
  (.unchecked_permissions | index("tunnel:write") != null and index("dns:write") != null)
' <<<"$st_offline" >/dev/null; then
  pass "offline status separates live read probes from unchecked write permissions"
else
  fail "offline status JSON" "$st_offline"
fi

# Recreate checkout only for v2 deploy manifest, then verify deploy, ingress reads, and doctor.
mkdir -p "$checkout/.kedgr" || die "recreate checkout dir for v2 deploy"
cat <<YML >"$checkout/.kedgr/kedgr.yml"
project: $PROJECT
network: $NETWORK
ingress:
  cloudflare:
    account_id: $acct_id
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $PROJECT-life-$nonce
    image: $pinned
apps:
  $app:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        health: {test: ["CMD", "true"], interval: 2s, timeout: 2s, start_period: 1s, retries: 3}
        hostnames:
          - app.life.example.com
YML

out=$(adm deploy "$app" --version "$WEB_V2_DIGEST" --manifest-dir "$checkout/.kedgr" 2>&1); code=$?
expect_code "deploy web v2 after local OAuth logout succeeds" 0 "$code" "$out"
ing_post=$(adm ingress status --json) || die "ingress status after logout"
if jq -e --arg tun "$tun_id_before" '.configured == true and .tunnel.id == $tun and (.connector | length > 0) and (.connector[0].running >= 1)' <<<"$ing_post" >/dev/null; then
  pass "ingress reads and connector stay healthy after local OAuth logout"
else
  fail "post-logout ingress status" "$ing_post"
fi
doc_post=$(adm doctor --json 2>"$work/doc-post.err"); code=$?
expect_code "doctor --json after local OAuth logout succeeds" 0 "$code" "$doc_post$(cat "$work/doc-post.err")"
if jq -e 'any(.checks[]; .name == "cloudflare_token" and .ok == true and .detail == "accepted")' <<<"$doc_post" >/dev/null; then
  pass "doctor credential check succeeds after local OAuth logout"
else
  fail "post-logout doctor check" "$doc_post"
fi

calls=$(curl_local -f "http://$addr/_fake/calls") || die "read fake calls after post-logout checks"
if jq -e '[.[] | select(.Operation == "authorize" or .Operation == "exchange" or .Operation == "refresh" or .Operation == "revoke")] | length == 0' <<<"$calls" >/dev/null; then
  pass "OAuth endpoints received zero requests during post-logout status, deploy, ingress reads, and doctor"
else
  fail "unexpected OAuth calls after logout" "$calls"
fi

finish
