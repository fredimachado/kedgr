#!/bin/bash
# 138-cloudflare-lifecycle exercises environment status without checkout or OAuth,
# rotation and ordered retirement (with deletion refusal, protected two-approval
# flow, rejected acknowledgement receipt reuse, and cross-machine --mark-retired),
# disconnection (dependency refusals, kept-tunnel completion and preservation,
# protected two-approval disconnect with lost deletion response and repeat no-op),
# managed credential health in doctor and monitoring (active, near-expiry, disabled,
# unavailable), and post-logout agent independence.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

nonce=$(openssl rand -hex 6)
owner="$FIXTURE_ID.$nonce"
acct_id="acct-life-$nonce"
prot_proj="$PROJECT-lprot-$nonce"
mark_proj="$PROJECT-lmark-$nonce"
adopt_proj="$PROJECT-ladopt-$nonce"
kept_proj="$PROJECT-lkept-$nonce"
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
mon_bin="$work/kedgr-mon"
mon_events="$work/monitor-events.jsonl"
cf_pid="$RUN/fakecloudflare-138.pid"
cf_log="$LOG/fakecloudflare-138.log"

login_pid=""
fake_started=""
agent_changed=""
mon_agent_started=""
state_moved=""
web_deployed=""
ingress_applied=""
adopt_deployed=""
kept_deployed=""
image_imported=""

die() { fail "$1" "${2:-}"; finish; }

start_mon_agent() { BIN="$mon_bin" start_agent; }
stop_mon_agent() { BIN="$mon_bin" stop_agent; }

build_monitor_overlay_agent() {
  local build_home
  build_home=$(getent passwd "$(id -u)" | cut -d: -f6) || return 1
  [ -n "$build_home" ] || return 1
  python3 - "$SRC" "$work" "$mon_events" "$REPO/test/e2e/tests/scenario-overlays.json" <<'PYMON' || return 1
import json
from pathlib import Path
import sys

src, work_dir, events_path = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
overlay = {}
changes_by_source = json.loads(Path(sys.argv[4]).read_text(encoding="utf-8"))["138-cloudflare-lifecycle"]
for name, changes in changes_by_source.items():
    source = src / name
    text = source.read_text(encoding="utf-8")
    for change in changes:
        before = change["before"]
        after = change["after"].replace('"@EVENTS_PATH@"', json.dumps(events_path))
        assert text.count(before) == 1, before
        text = text.replace(before, after, 1)
    target = work_dir / Path(name).name
    target.write_text(text, encoding="utf-8")
    overlay[str(source)] = str(target)
(work_dir / "overlay.json").write_text(json.dumps({"Replace": overlay}), encoding="utf-8")
PYMON
  (
    cd "$SRC" || exit 1
    HOME="$build_home" CGO_ENABLED=0 "$GO" build -buildvcs=false -overlay "$work/overlay.json" -o "$mon_bin" ./cmd/kedgr
  )
}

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
  if [ -n "$adopt_deployed" ]; then
    "$BIN" destroy --project "$adopt_proj" -e adopt --config "$cfg" --confirm "$adopt_proj/adopt" --tunnel >/dev/null 2>&1 || :
  fi
  if [ -n "$kept_deployed" ]; then
    "$BIN" destroy --project "$kept_proj" -e kept --config "$cfg" --confirm "$kept_proj/kept" --tunnel >/dev/null 2>&1 || :
  fi
  d network rm "$adopt_proj-adopt" "$kept_proj-kept" >/dev/null 2>&1 || :
  if [ -n "$ingress_applied" ]; then
    base_manifest | write_manifest >/dev/null 2>&1 || :
    adm ingress apply --manifest-dir "$MAN" >/dev/null 2>&1 || :
  fi
  if [ -n "$web_deployed" ]; then
    adm remove "$app" >/dev/null 2>&1 || :
  fi
  if [ -n "$mon_agent_started" ]; then
    stop_mon_agent >/dev/null 2>&1 || :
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
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$acct_id" -token-file "$manual_file" -zones life.example.com,extra.example.org
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "lifecycle fake ready" grep -Eq "$serving" "$cf_log" || die "start lifecycle fake"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
[ -n "$addr" ] || die "read lifecycle fake address"

cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure lifecycle OAuth runtime"

build_monitor_overlay_agent || die "build monitor overlay agent"

stop_agent || die "stop agent before configuring fake Cloudflare"
cp -a "$RUN/state" "$RUN/state.live" || die "backup live state"
state_moved=1
agent_changed=1

gen_agent_token() {
  local proj=$1 env=$2 name=$3 extra=${4:-} out tok ent
  if [ -n "$extra" ]; then
    out=$("$BIN" agent token --project "$proj" -e "$env" --name "$name" --scope admin "$extra") || return 1
  else
    out=$("$BIN" agent token --project "$proj" -e "$env" --name "$name" --scope admin) || return 1
  fi
  tok=$(printf '%s\n' "$out" | sed -n 's/^token: //p')
  ent=$(printf '%s\n' "$out" | sed -n '3p')
  printf '%s\n%s\n' "$tok" "$ent"
}

prot_human_gen=$(gen_agent_token "$prot_proj" prot human) || die "generate prot human token"
export KEDGR_CF138_PROT_HUMAN=$(printf '%s\n' "$prot_human_gen" | sed -n '1p')
prot_human_entry=$(printf '%s\n' "$prot_human_gen" | sed -n '2p')

prot_agent_gen=$(gen_agent_token "$prot_proj" prot bot --agent) || die "generate prot agent token"
export KEDGR_CF138_PROT_AGENT=$(printf '%s\n' "$prot_agent_gen" | sed -n '1p')
prot_agent_entry=$(printf '%s\n' "$prot_agent_gen" | sed -n '2p')

mark_gen=$(gen_agent_token "$mark_proj" mark admin) || die "generate mark token"
export KEDGR_CF138_MARK_TOKEN=$(printf '%s\n' "$mark_gen" | sed -n '1p')
mark_entry=$(printf '%s\n' "$mark_gen" | sed -n '2p')

adopt_gen=$(gen_agent_token "$adopt_proj" adopt admin) || die "generate adopt token"
export KEDGR_CF138_ADOPT_TOKEN=$(printf '%s\n' "$adopt_gen" | sed -n '1p')
adopt_entry=$(printf '%s\n' "$adopt_gen" | sed -n '2p')

kept_gen=$(gen_agent_token "$kept_proj" kept admin) || die "generate kept token"
export KEDGR_CF138_KEPT_TOKEN=$(printf '%s\n' "$kept_gen" | sed -n '1p')
kept_entry=$(printf '%s\n' "$kept_gen" | sed -n '2p')

for sub in prot mark adopt kept; do
  mkdir -p "$work/state-$sub" || die "mkdir state-$sub"
  openssl rand 32 >"$work/key-$sub" || die "generate key-$sub"
  chmod 600 "$work/key-$sub"
done
create_environment_network "$adopt_proj-adopt" || die "create adopt environment network"
create_environment_network "$kept_proj-kept" || die "create kept environment network"

jq --arg url "http://$addr/client/v4" \
  --arg pp "$prot_proj" --argjson ph "$prot_human_entry" --argjson pa "$prot_agent_entry" --arg pd "$work/state-prot" --arg pk "$work/key-prot" \
  --arg mp "$mark_proj" --argjson me "$mark_entry" --arg md "$work/state-mark" --arg mk "$work/key-mark" \
  --arg ap "$adopt_proj" --argjson ae "$adopt_entry" --arg ad "$work/state-adopt" --arg ak "$work/key-adopt" \
  --arg kp "$kept_proj" --argjson ke "$kept_entry" --arg kd "$work/state-kept" --arg kk "$work/key-kept" '
  .cloudflare_api_url = $url |
  .environments += [
    {project:$pp, environment:"prot", protected:true, state_dir:$pd, key_file:$pk, tokens:[$ph, $pa]},
    {project:$mp, environment:"mark", state_dir:$md, key_file:$mk, tokens:[$me]},
    {project:$ap, environment:"adopt", state_dir:$ad, key_file:$ak, tokens:[$ae]},
    {project:$kp, environment:"kept", state_dir:$kd, key_file:$kk, tokens:[$ke]}
  ]
' "$RUN/agent.json" >"$RUN/agent.json.new" || die "update agent.json"
chmod 600 "$RUN/agent.json.new"
mv -f "$RUN/agent.json.new" "$RUN/agent.json"
start_mon_agent >/dev/null || die "start agent with fake Cloudflare"
mon_agent_started=1
pass "agent running with fake Cloudflare"

agent_url=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url' "$RUN/admin.json") || die "read agent URL"
main_token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$RUN/admin.json") || die "read main token env"

cfg="$work/config.json"
cfg_bot="$work/config-bot.json"
jq -n --arg mp "$PROJECT" --arg me "$ENVN" --arg mte "$main_token_env" \
  --arg pp "$prot_proj" --arg kp "$mark_proj" --arg ap "$adopt_proj" --arg tp "$kept_proj" --arg u "$agent_url" '{
  projects: {
    ($mp): {environments: {($me): {url: $u, token_env: $mte}}},
    ($pp): {environments: {"prot": {url: $u, token_env: "KEDGR_CF138_PROT_HUMAN"}}},
    ($kp): {environments: {"mark": {url: $u, token_env: "KEDGR_CF138_MARK_TOKEN"}}},
    ($ap): {environments: {"adopt": {url: $u, token_env: "KEDGR_CF138_ADOPT_TOKEN"}}},
    ($tp): {environments: {"kept": {url: $u, token_env: "KEDGR_CF138_KEPT_TOKEN"}}}
  }
}' >"$cfg" || die "write CLI config"
chmod 600 "$cfg"
jq -n --arg pp "$prot_proj" --arg u "$agent_url" '{
  projects: {
    ($pp): {environments: {"prot": {url: $u, token_env: "KEDGR_CF138_PROT_AGENT"}}}
  }
}' >"$cfg_bot" || die "write bot CLI config"
chmod 600 "$cfg_bot"

write_life_checkout() {
  local dir=$1 proj=$2 tun=$3 host=${4:-app.life.example.com} net=${5:-$NETWORK}
  mkdir -p "$dir/.kedgr" || return 1
  cat <<YML >"$dir/.kedgr/kedgr.yml"
project: $proj
network: $net
ingress:
  cloudflare:
    account_id: $acct_id
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $tun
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
          - $host
YML
}

write_life_checkout "$checkout" "$PROJECT" "$PROJECT-life-$nonce" "app.life.example.com" "$NETWORK" || die "write main lifecycle checkout"
write_life_checkout "$work/prot" "$prot_proj" "$prot_proj-tun-$nonce" "app.life.example.com" "$prot_proj-prot" || die "write prot lifecycle checkout"
write_life_checkout "$work/mark" "$mark_proj" "$mark_proj-tun-$nonce" "app.life.example.com" "$mark_proj-mark" || die "write mark lifecycle checkout"
write_life_checkout "$work/adopt" "$adopt_proj" "$adopt_proj-tun-$nonce" "adopt.life.example.com" "$adopt_proj-adopt" || die "write adopt lifecycle checkout"
write_life_checkout "$work/kept" "$kept_proj" "$kept_proj-tun-$nonce" "kept.life.example.com" "$kept_proj-kept" || die "write kept lifecycle checkout"

out=$("$CF_CLI_BIN" context link --config "$cfg" --manifest-dir "$checkout" 2>&1); code=$?
expect_code "link lifecycle checkout" 0 "$code" "$out"
out=$("$CF_CLI_BIN" context link --config "$cfg_bot" --manifest-dir "$work/prot" 2>&1); code=$?
expect_code "link protected bot checkout" 0 "$code" "$out"
out=$("$CF_CLI_BIN" context link --config "$cfg" --manifest-dir "$work/mark" 2>&1); code=$?
expect_code "link mark-retired checkout" 0 "$code" "$out"
out=$("$CF_CLI_BIN" context link --config "$cfg" --manifest-dir "$work/adopt" 2>&1); code=$?
expect_code "link adopt checkout" 0 "$code" "$out"
out=$("$CF_CLI_BIN" context link --config "$cfg" --manifest-dir "$work/kept" 2>&1); code=$?
expect_code "link kept checkout" 0 "$code" "$out"

"$CF_CLI_BIN" cloudflare login --permissions dns --no-browser --json >"$work/login.out" 2>"$work/login.err" </dev/null &
login_pid=$!
wait_for "lifecycle login start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/' "$work/login.err" || die "capture lifecycle start link"
start=$(grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/login.err" | sed -n '1p')
cb_host=${start#http://}; cb_host=${cb_host%%/*}
payload=$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a "$acct_id" '{
  client_id: $cid,
  grant_id: "grant-138",
  redirect_uri: $cb,
  scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
  accounts: [$a],
  account_fixtures: [{id: $a, name: "Lifecycle account"}]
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
fake_before=$(curl_local -f "http://$addr/_fake/state") || die "fake state before checkout removal"
tun_id_before=$(jq -er '.tunnel.id' <<<"$ing_before") || die "tunnel ID before"
dns_id_before=$(jq -er '.records["life.example.com"][] | select(.name == "app.life.example.com") | .id' <<<"$fake_before") || die "DNS record ID before"
conn_svc_before=$(d service inspect "$connector" --format '{{.ID}}') || die "connector ID before"
app_svc_before=$(d service inspect "$service" --format '{{.ID}}') || die "app service ID before"
[ -n "$tun_id_before" ] && [ -n "$dns_id_before" ] && [ -n "$conn_svc_before" ] && [ -n "$app_svc_before" ] || die "missing recorded infrastructure IDs"
pass "recorded stable tunnel, DNS, connector, and service identities"

# Connect the isolated protected and mark-retired fixtures before removing all checkouts.
out=$("$CF_CLI_BIN" cloudflare connect --context "$prot_proj/prot" --config "$cfg_bot" --confirm "$prot_proj/prot" --json 2>"$work/prot-conn.err"); code=$?
expect_code "connect protected fixture returns exitHeld (3)" 3 "$code" "$out$(cat "$work/prot-conn.err")"
prot_init_ap=$(jq -er '.held_approval_id' <<<"$out") || die "read initial protected approval ID"
out=$("$BIN" approve "$prot_init_ap" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "approve initial protected connect" 0 "$code" "$out"
out=$("$CF_CLI_BIN" cloudflare connect --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/prot-conn-res.err"); code=$?
expect_code "resume initial protected connect" 0 "$code" "$out$(cat "$work/prot-conn-res.err")"

out=$("$CF_CLI_BIN" cloudflare connect --context "$mark_proj/mark" --config "$cfg" --confirm "$mark_proj/mark" --json 2>"$work/mark-conn.err"); code=$?
expect_code "connect mark-retired fixture succeeds" 0 "$code" "$out$(cat "$work/mark-conn.err")"

# 2. Remove checkouts entirely; run status --context, rotate --context, and status again.
rm -rf "$checkout" "$work/prot" "$work/mark"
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

# 2 (rotate). Rotate without a checkout; verify new active ID, previous deletion, and unchanged infrastructure.
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset fake calls before step 2 rotate"
rot_out=$("$CF_CLI_BIN" cloudflare rotate --context "$PROJECT/$ENVN" --config "$cfg" --confirm "$PROJECT/$ENVN" --json 2>"$work/rot2.err"); code=$?
expect_code "rotate --context succeeds without checkout" 0 "$code" "$rot_out$(cat "$work/rot2.err")"
if jq -e '.outcome_state == "rotated" and .credential_installed == true and .credential_confirmed == true and .retirement_pending == false' <<<"$rot_out" >/dev/null; then
  pass "rotate --context reported completed rotation"
else
  fail "rotate --context outcome" "$rot_out"
fi

st_after2=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$cfg" --json 2>"$work/st-after2.err"); code=$?
expect_code "status --context after rotate succeeds" 0 "$code" "$st_after2$(cat "$work/st-after2.err")"
new_child_id=$(jq -er '.current.id' <<<"$st_after2") || die "read rotated token ID"
if [ "$new_child_id" != "$child_id" ] && jq -e '.previous == null and .provider_verification == "verified" and .management == "managed"' <<<"$st_after2" >/dev/null; then
  pass "status after rotate shows new verified active ID and cleared previous record"
else
  fail "status after rotate" "$st_after2"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after step 2 rotate"
if jq -e --arg old "$child_id" '([.[] | select(.Operation == "tokens_create")] | length == 1) and ([.[] | select(.Operation == "tokens_delete" and .TokenID == $old)] | length == 1)' <<<"$calls" >/dev/null; then
  pass "rotate created one replacement token and deleted the previous token"
else
  fail "step 2 rotate calls" "$calls"
fi

ing_after2=$(adm ingress status --json) || die "ingress status after rotate"
fake_after2=$(curl_local -f "http://$addr/_fake/state") || die "fake state after rotate"
expect_eq "tunnel ID preserved across rotation" "$tun_id_before" "$(jq -er '.tunnel.id' <<<"$ing_after2")"
expect_eq "DNS record ID preserved across rotation" "$dns_id_before" "$(jq -er '.records["life.example.com"][] | select(.name == "app.life.example.com") | .id' <<<"$fake_after2")"
expect_eq "connector service ID preserved across rotation" "$conn_svc_before" "$(d service inspect "$connector" --format '{{.ID}}')"
expect_eq "app service ID preserved across rotation" "$app_svc_before" "$(d service inspect "$service" --format '{{.ID}}')"
child_id="$new_child_id"

# 3. Inject a refusal on old-token deletion; confirm replacement works and old ID stays pending;
#    resume and assert zero new token POST.
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg a "$acct_id" '{operation:"tokens_delete", account_id:$a, phase:"before", mode:"status", status:403}')" \
  "http://$addr/_fake/faults" >/dev/null || die "arm 403 tokens_delete fault"

rot3_out=$("$CF_CLI_BIN" cloudflare rotate --context "$PROJECT/$ENVN" --config "$cfg" --confirm "$PROJECT/$ENVN" --json 2>"$work/rot3.err"); code=$?
expect_code "rotate with deletion refusal returns exit 1" 1 "$code" "$rot3_out$(cat "$work/rot3.err")"
st3_pend=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$cfg" --json 2>"$work/st3-pend.err"); code=$?
expect_code "status after deletion refusal succeeds" 0 "$code" "$st3_pend$(cat "$work/st3-pend.err")"
step3_new_id=$(jq -er '.current.id' <<<"$st3_pend") || die "read step 3 replacement token ID"
if [ "$step3_new_id" != "$child_id" ] && jq -e --arg old "$child_id" '.previous.id == $old and .management == "active_replacement_awaiting_retirement" and all(.checks[]; .state == "ok")' <<<"$st3_pend" >/dev/null; then
  pass "deletion refusal kept working replacement active and previous ID pending"
else
  fail "status after deletion refusal" "$st3_pend"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 3 resume"
res3_out=$("$CF_CLI_BIN" cloudflare rotate --context "$PROJECT/$ENVN" --config "$cfg" --resume --json 2>"$work/res3.err"); code=$?
expect_code "rotate --resume after deletion refusal succeeds" 0 "$code" "$res3_out$(cat "$work/res3.err")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after step 3 resume"
if jq -e --arg old "$child_id" '([.[] | select(.Operation == "tokens_create")] | length == 0) and ([.[] | select(.Operation == "tokens_delete" and .TokenID == $old)] | length == 1)' <<<"$calls" >/dev/null; then
  pass "rotate --resume retired previous token with zero new token POST"
else
  fail "step 3 resume calls" "$calls"
fi
st3_done=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$cfg" --json) || die "status after step 3 resume"
if jq -e --arg cur "$step3_new_id" '.current.id == $cur and .previous == null and .management == "managed"' <<<"$st3_done" >/dev/null; then
  pass "step 3 resume cleared previous record and kept replacement active"
else
  fail "status after step 3 resume" "$st3_done"
fi
child_id="$step3_new_id"

# 3b. Add a hostname in a second zone; confirm ingress apply refuses under the single-zone token,
#     connect replaces the managed credential with the two-zone policy and retires the previous
#     token, and ingress apply then publishes the new hostname.
mkdir -p "$work/life-v2/.kedgr" || die "mkdir life-v2 manifest"
cat <<YML >"$work/life-v2/.kedgr/kedgr.yml"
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
          - extra.extra.example.org
YML

out=$(adm ingress apply --dry-run --manifest-dir "$work/life-v2/.kedgr" 2>&1); code=$?
expect_code "ingress apply --dry-run refuses new zone before connect replace" 1 "$code" "$out"
if grep -q "kedgr cloudflare connect" <<<"$out"; then
  pass "ingress preflight directed operator to kedgr cloudflare connect for the new zone"
else
  fail "ingress preflight missing connect guidance" "$out"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 3b connect replace"
rep_out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$cfg" --manifest-dir "$work/life-v2/.kedgr" --confirm "$PROJECT/$ENVN" --json 2>"$work/rep3b.err"); code=$?
expect_code "connect replaces managed credential for second zone" 0 "$code" "$rep_out$(cat "$work/rep3b.err")"
if jq -e '.outcome_state == "connected" and .credential_installed == true and .credential_confirmed == true and .retirement_pending == false' <<<"$rep_out" >/dev/null; then
  pass "connect replace reported connected with cleared retirement"
else
  fail "connect replace outcome" "$rep_out"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after step 3b connect replace"
if jq -e --arg old "$child_id" '([.[] | select(.Operation == "tokens_create")] | length == 1) and ([.[] | select(.Operation == "tokens_delete" and .TokenID == $old)] | length == 1)' <<<"$calls" >/dev/null; then
  pass "connect replace created one two-zone token and retired the previous token"
else
  fail "step 3b connect replace calls" "$calls"
fi
st3b=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$cfg" --json) || die "status after step 3b connect replace"
step3b_new_id=$(jq -er '.current.id' <<<"$st3b") || die "read step 3b token ID"
if [ "$step3b_new_id" != "$child_id" ] && jq -e '.previous == null and (.credential_zones | length == 2) and .provider_verification == "verified"' <<<"$st3b" >/dev/null; then
  pass "status after connect replace confirms two zones and cleared previous record"
else
  fail "status after connect replace" "$st3b"
fi
child_id="$step3b_new_id"

out=$(adm ingress apply --manifest-dir "$work/life-v2/.kedgr" 2>&1); code=$?
expect_code "ingress apply succeeds for second-zone hostname after connect replace" 0 "$code" "$out"
fake_after3b=$(curl_local -f "http://$addr/_fake/state") || die "fake state after step 3b ingress apply"
if jq -e '.records["extra.example.org"][] | select(.name == "extra.extra.example.org")' <<<"$fake_after3b" >/dev/null; then
  pass "second-zone hostname DNS record published after connect replace"
else
  fail "second-zone DNS record missing after ingress apply" "$fake_after3b"
fi

# 4. Rotate with a protected agent token: held install -> approve -> resume deletes old token and
#    holds separate retirement acknowledgement -> approve -> verify exact 2 approvals for rotation.
prot_st0=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json) || die "initial protected status"
prot_old_id=$(jq -er '.current.id' <<<"$prot_st0") || die "read protected initial token ID"
ap_before=$("$BIN" approvals --all --project "$prot_proj" -e prot --config "$cfg" --json | jq 'length') || die "count approvals before protected rotate"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 4 protected rotate"
p_rot=$("$CF_CLI_BIN" cloudflare rotate --context "$prot_proj/prot" --config "$cfg_bot" --confirm "$prot_proj/prot" --json 2>"$work/prot-rot.err"); code=$?
expect_code "protected rotate installation returns exitHeld (3)" 3 "$code" "$p_rot$(cat "$work/prot-rot.err")"
p_inst_ap=$(jq -er '.held_approval_id' <<<"$p_rot") || die "read protected rotate install approval ID"
prot_st_held=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json) || die "protected status while install held"
if jq -e --arg old "$prot_old_id" '.current.id == $old and .previous == null' <<<"$prot_st_held" >/dev/null; then
  pass "held rotation installation preserved active credential unchanged"
else
  fail "protected status while install held" "$prot_st_held"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "calls after held protected rotate"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 1) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "held rotation installation performed zero early deletions"
else
  fail "calls after held protected rotate" "$calls"
fi

out=$("$BIN" approve "$p_inst_ap" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "approve protected rotation installation" 0 "$code" "$out"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 4 resume"
p_res1=$("$CF_CLI_BIN" cloudflare rotate --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/prot-res1.err"); code=$?
expect_code "protected rotate resume holds retirement acknowledgement (exit 3)" 3 "$code" "$p_res1$(cat "$work/prot-res1.err")"
p_ret_ap=$(jq -er '.held_approval_id' <<<"$p_res1") || die "read protected retirement approval ID"
[ "$p_ret_ap" != "$p_inst_ap" ] || die "retirement approval ID must differ from install approval ID"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "calls after step 4 resume"
if jq -e --arg old "$prot_old_id" '([.[] | select(.Operation == "tokens_create")] | length == 0) and ([.[] | select(.Operation == "tokens_delete" and .TokenID == $old)] | length == 1)' <<<"$calls" >/dev/null; then
  pass "protected resume verified replacement, deleted previous token once, and held acknowledgement"
else
  fail "calls after step 4 resume" "$calls"
fi
prot_st_ack=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json) || die "protected status while retirement ack held"
if jq -e --arg old "$prot_old_id" '.previous.id == $old and .current.id != $old and all(.checks[]; .state == "ok")' <<<"$prot_st_ack" >/dev/null; then
  pass "held retirement acknowledgement kept previous record until approved"
else
  fail "protected status while retirement ack held" "$prot_st_ack"
fi

out=$("$BIN" approve "$p_ret_ap" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "approve protected retirement acknowledgement" 0 "$code" "$out"

p_res2=$("$CF_CLI_BIN" cloudflare rotate --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/prot-res2.err"); code=$?
expect_code "protected rotate final resume succeeds" 0 "$code" "$p_res2$(cat "$work/prot-res2.err")"
prot_st_done=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json) || die "protected status after rotation"
ap_after=$("$BIN" approvals --all --project "$prot_proj" -e prot --config "$cfg" --json | jq 'length') || die "count approvals after protected rotate"
expect_eq "protected rotation created exactly two approvals" "$((ap_before + 2))" "$ap_after"
if jq -e '.previous == null and .management == "managed"' <<<"$prot_st_done" >/dev/null; then
  pass "protected rotation completed cleanly with exact two-approval count"
else
  fail "protected status after rotation" "$prot_st_done"
fi

# 5. Reject another retirement acknowledgement after provider deletion; confirm Previous remains
#    and active credential works; resume with verified receipt (zero DELETE, zero POST) and approve.
s5_old_id=$(jq -er '.current.id' <<<"$prot_st_done") || die "read step 5 initial token ID"
s5_rot=$("$CF_CLI_BIN" cloudflare rotate --context "$prot_proj/prot" --config "$cfg_bot" --confirm "$prot_proj/prot" --json 2>"$work/s5-rot.err"); code=$?
expect_code "step 5 protected rotate install returns exitHeld (3)" 3 "$code" "$s5_rot$(cat "$work/s5-rot.err")"
s5_inst_ap=$(jq -er '.held_approval_id' <<<"$s5_rot") || die "read step 5 install approval ID"
out=$("$BIN" approve "$s5_inst_ap" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "approve step 5 install" 0 "$code" "$out"

s5_res1=$("$CF_CLI_BIN" cloudflare rotate --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/s5-res1.err"); code=$?
expect_code "step 5 resume holds first retirement acknowledgement (exit 3)" 3 "$code" "$s5_res1$(cat "$work/s5-res1.err")"
s5_ret_ap1=$(jq -er '.held_approval_id' <<<"$s5_res1") || die "read step 5 first retirement approval ID"
out=$("$BIN" reject "$s5_ret_ap1" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "human admin rejects first retirement acknowledgement" 0 "$code" "$out"

s5_st_rej=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json) || die "status after rejected retirement ack"
if jq -e --arg old "$s5_old_id" '.previous.id == $old and .current.id != $old and all(.checks[]; .state == "ok")' <<<"$s5_st_rej" >/dev/null; then
  pass "rejected retirement acknowledgement preserved Previous while replacement remained active"
else
  fail "status after rejected retirement ack" "$s5_st_rej"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 5 receipt resume"
s5_res2=$("$CF_CLI_BIN" cloudflare rotate --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/s5-res2.err"); code=$?
expect_code "step 5 resume submits replacement retirement acknowledgement (exit 3)" 3 "$code" "$s5_res2$(cat "$work/s5-res2.err")"
s5_ret_ap2=$(jq -er '.held_approval_id' <<<"$s5_res2") || die "read step 5 replacement retirement approval ID"
[ "$s5_ret_ap2" != "$s5_ret_ap1" ] || die "replacement retirement approval ID must be new"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "calls after step 5 receipt resume"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 0) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "rejected retirement resume reused verified local deletion receipt with zero provider DELETE or POST"
else
  fail "unexpected provider mutations on rejected retirement resume" "$calls"
fi

out=$("$BIN" approve "$s5_ret_ap2" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "approve replacement retirement acknowledgement" 0 "$code" "$out"
s5_res3=$("$CF_CLI_BIN" cloudflare rotate --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/s5-res3.err"); code=$?
expect_code "step 5 final resume succeeds" 0 "$code" "$s5_res3$(cat "$work/s5-res3.err")"
s5_st_done=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json) || die "status after step 5 completion"
if jq -e '.previous == null and .management == "managed"' <<<"$s5_st_done" >/dev/null; then
  pass "step 5 replacement acknowledgement cleared Previous cleanly"
else
  fail "status after step 5 completion" "$s5_st_done"
fi

# 6. Separate isolated fixture with no local attempt evidence and an already-deleted previous token:
#    resume from another CLI profile refuses automatic clear, --mark-retired clears only matching
#    previous ID with zero provider DELETE, and a subsequent rotation succeeds.
mark_st0=$("$CF_CLI_BIN" cloudflare status --context "$mark_proj/mark" --config "$cfg" --json) || die "initial mark fixture status"
mark_old_id=$(jq -er '.current.id' <<<"$mark_st0") || die "read initial mark token ID"

curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg a "$acct_id" '{operation:"tokens_delete", account_id:$a, phase:"before", mode:"status", status:403}')" \
  "http://$addr/_fake/faults" >/dev/null || die "arm 403 delete fault for step 6 fixture"
m_rot=$("$CF_CLI_BIN" cloudflare rotate --context "$mark_proj/mark" --config "$cfg" --confirm "$mark_proj/mark" --json 2>"$work/mark-rot.err"); code=$?
expect_code "step 6 rotate stops with pending retirement on delete refusal" 1 "$code" "$m_rot$(cat "$work/mark-rot.err")"
mark_st_pend=$("$CF_CLI_BIN" cloudflare status --context "$mark_proj/mark" --config "$cfg" --json) || die "mark status while pending"
mark_cur_id=$(jq -er '.current.id' <<<"$mark_st_pend") || die "read mark current token ID"
expect_eq "step 6 pending previous ID" "$mark_old_id" "$(jq -er '.previous.id' <<<"$mark_st_pend")"

# Simulate out-of-band deletion of mark_old_id and a second machine/profile with no local attempt evidence.
rm_payload=$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a "$acct_id" --arg id "$mark_old_id" '{
  client_id: $cid,
  grant_id: "grant-138-rm",
  redirect_uri: $cb,
  scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
  accounts: [$a],
  remove_token_fixtures: [{account_id: $a, id: $id}]
}') || die "build remove_token_fixtures payload"
curl_local -f -X POST -H 'Content-Type: application/json' -d "$rm_payload" "http://$addr/_fake/oauth" >/dev/null || die "remove previous token out-of-band"

other_state="$work/state-other-profile"
cp -a "$KEDGR_E2E_CLOUDFLARE_STATE_DIR" "$other_state" || die "copy OAuth session to second profile"
rm -rf "$other_state/attempts" "$KEDGR_E2E_CLOUDFLARE_STATE_DIR/attempts"
cfg_other="$work/config-other.json"
cp "$cfg" "$cfg_other" || die "copy CLI config for second profile"
chmod 600 "$cfg_other"

other_plain=$(KEDGR_E2E_CLOUDFLARE_STATE_DIR="$other_state" "$CF_CLI_BIN" cloudflare rotate --context "$mark_proj/mark" --config "$cfg_other" --resume 2>"$work/other-plain.err"); code=$?
expect_code "second-profile plain --resume refuses automatic clear of absent previous token" 1 "$code" "$other_plain$(cat "$work/other-plain.err")"
if grep -q -- "--mark-retired $mark_old_id" <<<"$other_plain"; then
  pass "second-profile plain --resume guided operator to explicit --mark-retired"
else
  fail "missing --mark-retired guidance in second-profile resume" "$other_plain"
fi

other_cur=$(KEDGR_E2E_CLOUDFLARE_STATE_DIR="$other_state" "$CF_CLI_BIN" cloudflare rotate --context "$mark_proj/mark" --config "$cfg_other" --resume --mark-retired "$mark_cur_id" --confirm "$mark_proj/mark" --json 2>"$work/other-cur.err"); code=$?
expect_code "--mark-retired rejects active current token ID" 1 "$code" "$other_cur$(cat "$work/other-cur.err")"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before --mark-retired"
other_ack=$(KEDGR_E2E_CLOUDFLARE_STATE_DIR="$other_state" "$CF_CLI_BIN" cloudflare rotate --context "$mark_proj/mark" --config "$cfg_other" --resume --mark-retired "$mark_old_id" --confirm "$mark_proj/mark" --json 2>"$work/other-ack.err"); code=$?
expect_code "explicit --mark-retired clears absent previous ID from another profile" 0 "$code" "$other_ack$(cat "$work/other-ack.err")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after --mark-retired"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 0) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "explicit --mark-retired cleared previous record with zero provider DELETE or POST"
else
  fail "unexpected provider mutations during --mark-retired" "$calls"
fi

mark_st_cleared=$("$CF_CLI_BIN" cloudflare status --context "$mark_proj/mark" --config "$cfg" --json) || die "mark status after --mark-retired"
if jq -e --arg cur "$mark_cur_id" '.current.id == $cur and .previous == null and .management == "managed"' <<<"$mark_st_cleared" >/dev/null; then
  pass "previous record cleared while active credential stayed intact"
else
  fail "mark status after --mark-retired" "$mark_st_cleared"
fi

m_rot2=$("$CF_CLI_BIN" cloudflare rotate --context "$mark_proj/mark" --config "$cfg" --confirm "$mark_proj/mark" --json 2>"$work/mark-rot2.err"); code=$?
expect_code "subsequent rotation succeeds after --mark-retired" 0 "$code" "$m_rot2$(cat "$work/mark-rot2.err")"
if jq -e '.outcome_state == "rotated" and .retirement_pending == false' <<<"$m_rot2" >/dev/null; then
  pass "fixture rotated again cleanly after --mark-retired"
else
  fail "subsequent rotation outcome after --mark-retired" "$m_rot2"
fi

# 7. Try disconnect with active ingress and with outstanding adopted DNS cleanup.
#    Each refusal must leave provider and agent state unchanged.
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 7a active ingress disconnect"
d_active=$("$CF_CLI_BIN" cloudflare disconnect --context "$PROJECT/$ENVN" --config "$cfg" --confirm "$PROJECT/$ENVN" --json 2>"$work/d-active.err"); code=$?
d_active_err=$(cat "$work/d-active.err")
expect_code "disconnect refused with active ingress" 1 "$code" "$d_active$d_active_err"
if jq -e '.outcome_state == "blocked"' <<<"$d_active" >/dev/null && grep -q "cannot disconnect managed Cloudflare credential while dependencies remain" <<<"$d_active_err" && grep -q "ingress" <<<"$d_active_err"; then
  pass "active ingress disconnect refusal reported blocked ingress dependency diagnostic"
else
  fail "active ingress disconnect refusal missing expected dependency diagnostic" "$d_active$d_active_err"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after step 7a refusal"
if jq -e '([.[] | select(.Operation == "tokens_delete")] | length == 0) and ([.[] | select(.Operation == "tokens_create")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "active ingress disconnect refusal left Cloudflare provider state unchanged"
else
  fail "active ingress disconnect refusal mutated provider" "$calls"
fi
st_still_active=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$cfg" --json) || die "status after active ingress disconnect refusal"
if jq -e --arg id "$child_id" '.mode == "managed" and .current.id == $id and .previous == null' <<<"$st_still_active" >/dev/null; then
  pass "active ingress disconnect refusal left agent credential unchanged"
else
  fail "agent credential changed after active ingress disconnect refusal" "$st_still_active"
fi

# 7b. Outstanding adopted DNS cleanup blocks disconnect and leaves state unchanged.
adopt_tun_id=$(curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg name "$adopt_proj-tun-$nonce" '{name:$name, remote:true}')" \
  "http://$addr/_fake/tunnels" | jq -er '.id') || die "seed pre-existing tunnel for adopted DNS fixture"
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg target "$adopt_tun_id.cfargotunnel.com" '{zone:"life.example.com", record:{type:"CNAME", name:"adopt.life.example.com", content:$target, proxied:true, comment:"team-owned-record"}}')" \
  "http://$addr/_fake/records" >/dev/null || die "seed pre-existing CNAME for adopted DNS fixture"

out=$("$CF_CLI_BIN" cloudflare connect --context "$adopt_proj/adopt" --config "$cfg" --confirm "$adopt_proj/adopt" --json 2>"$work/adopt-conn.err"); code=$?
expect_code "connect adopted-DNS fixture succeeds" 0 "$code" "$out$(cat "$work/adopt-conn.err")"
adopt_tok_id=$("$CF_CLI_BIN" cloudflare status --context "$adopt_proj/adopt" --config "$cfg" --json | jq -er '.current.id') || die "read adopt token ID"

adopt_deployed=1
out=$("$BIN" deploy "$app" --version "$WEB_V1_DIGEST" --project "$adopt_proj" -e adopt --config "$cfg" --manifest-dir "$work/adopt/.kedgr" 2>&1); code=$?
expect_code "deploy web v1 on adopted-DNS fixture" 0 "$code" "$out"
out=$("$BIN" ingress apply --project "$adopt_proj" -e adopt --config "$cfg" --manifest-dir "$work/adopt/.kedgr" 2>&1); code=$?
expect_code "apply ingress adopting pre-existing DNS record" 0 "$code" "$out"

# Fail DNS release during destroy via /_fake/faults (OAuthFake handles managed token dns_records)
# so adopted DNS cleanup stays outstanding.
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg a "$acct_id" '{operation:"dns_records", account_id:$a, phase:"before", mode:"status", status:503}')" \
  "http://$addr/_fake/faults" >/dev/null || die "arm 503 failure on dns_records"
out=$("$BIN" destroy --project "$adopt_proj" -e adopt --config "$cfg" --confirm "$adopt_proj/adopt" --tunnel 2>&1); code=$?
if [ "$code" -eq 0 ]; then
  fail "destroy with failing adopted DNS release unexpectedly succeeded" "$out"
elif grep -Eq "Cloudflare unavailable|ingress publish failed" <<<"$out"; then
  pass "destroy stopped with Cloudflare DNS cleanup failure diagnostic"
else
  fail "destroy failed without expected Cloudflare DNS diagnostic" "$out"
fi
curl_local -f -X DELETE "http://$addr/_fake/faults" >/dev/null || die "clear dns_records fault"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 7b disconnect"
d_adopt=$("$CF_CLI_BIN" cloudflare disconnect --context "$adopt_proj/adopt" --config "$cfg" --confirm "$adopt_proj/adopt" --json 2>"$work/d-adopt.err"); code=$?
d_adopt_err=$(cat "$work/d-adopt.err")
expect_code "disconnect refused while adopted DNS cleanup remains" 1 "$code" "$d_adopt$d_adopt_err"
if jq -e '.outcome_state == "blocked"' <<<"$d_adopt" >/dev/null && grep -q "cannot disconnect managed Cloudflare credential while dependencies remain" <<<"$d_adopt_err" && grep -q "routes" <<<"$d_adopt_err"; then
  pass "outstanding adopted DNS disconnect refusal reported blocked routes dependency diagnostic"
else
  fail "outstanding adopted DNS disconnect refusal missing expected routes dependency diagnostic" "$d_adopt$d_adopt_err"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after step 7b refusal"
if jq -e '([.[] | select(.Operation == "tokens_delete")] | length == 0) and ([.[] | select(.Operation == "tokens_create")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "outstanding adopted DNS disconnect refusal left provider unchanged"
else
  fail "outstanding adopted DNS disconnect refusal mutated provider" "$calls"
fi
st_adopt_still=$("$CF_CLI_BIN" cloudflare status --context "$adopt_proj/adopt" --config "$cfg" --json) || die "adopt status after disconnect refusal"
if jq -e --arg id "$adopt_tok_id" '.mode == "managed" and .current.id == $id and .previous == null and ((.dependencies // []) | index("routes") != null)' <<<"$st_adopt_still" >/dev/null; then
  pass "outstanding adopted DNS disconnect refusal left credential and route dependency unchanged"
else
  fail "adopt state after disconnect refusal" "$st_adopt_still"
fi

retained_reason="managed Cloudflare credential is restricted to configured zones and cannot verify whether records in other zones point at the tunnel; delete the tunnel in Cloudflare and run kedgr destroy --tunnel again"
adopt_tun_name="$adopt_proj-tun-$nonce"

# 8. Destroy disposable ingress using restricted credentials: verify tunnel is kept.
#    8a (adopt fixture): delete tunnel via fake operator control, rerun destroy --tunnel, then disconnect.
adopt_preview=$("$BIN" destroy --project "$adopt_proj" -e adopt --config "$cfg" --confirm "$adopt_proj/adopt" --tunnel --dry-run --json) || die "preview adopted tunnel retention"
jq -e --arg id "$adopt_tun_id" --arg name "$adopt_tun_name" --arg reason "$retained_reason" '.destroy.tunnel.id == $id and .destroy.tunnel.name == $name and .destroy.tunnel.reasons == [$reason]' <<<"$adopt_preview" >/dev/null || die "adopted preview must not propose a rename" "$adopt_preview"
out=$("$BIN" destroy --project "$adopt_proj" -e adopt --config "$cfg" --confirm "$adopt_proj/adopt" --tunnel 2>&1); code=$?
expect_code "destroy adopt fixture under restricted credential succeeds" 0 "$code" "$out"
adopt_deployed=""
st_adopt_kept=$("$CF_CLI_BIN" cloudflare status --context "$adopt_proj/adopt" --config "$cfg" --json) || die "adopt status after restricted destroy"
if jq -e --arg tid "$adopt_tun_id" --arg name "$adopt_tun_name" '.kept_tunnel.id == $tid and .kept_tunnel.name == $name and ((.dependencies // []) | length == 0)' <<<"$st_adopt_kept" >/dev/null; then
  pass "restricted destroy kept tunnel and cleared live dependencies on adopt fixture"
else
  fail "adopt status after restricted destroy" "$st_adopt_kept"
fi

fake_adopt=$(curl_local -f "http://$addr/_fake/state") || die "read adopted tunnel after restricted destroy"
if jq -e --arg id "$adopt_tun_id" --arg name "$adopt_tun_name"   \
  '([.tunnels[] | select(.id == $id and .name == $name and .deleted_at == null)] | length == 1) and ([.writes[] | select(.kind == "tunnel_rename" and .target == $id)] | length == 0)' <<<"$fake_adopt" >/dev/null; then
  pass "adopted tunnel kept its exact name $adopt_tun_name ($adopt_tun_id) without PATCH"
else
  fail "adopted tunnel name or rename writes changed" "$fake_adopt"
fi

manual_tok=$(cat "$manual_file")
curl_local -f -X DELETE -H "Authorization: Bearer $manual_tok" \
  "http://$addr/client/v4/accounts/$acct_id/cfd_tunnel/$adopt_tun_id" >/dev/null || die "delete kept tunnel through operator control"
out=$("$BIN" destroy --project "$adopt_proj" -e adopt --config "$cfg" --confirm "$adopt_proj/adopt" --tunnel 2>&1); code=$?
expect_code "rerun destroy --tunnel clears kept tunnel record once absent in Cloudflare" 0 "$code" "$out"
st_adopt_cleared=$("$CF_CLI_BIN" cloudflare status --context "$adopt_proj/adopt" --config "$cfg" --json) || die "adopt status after kept tunnel cleared"
if jq -e '.kept_tunnel == null' <<<"$st_adopt_cleared" >/dev/null; then
  pass "rerun destroy --tunnel cleared kept_tunnel record cleanly"
else
  fail "kept_tunnel still present after destroy --tunnel" "$st_adopt_cleared"
fi
d_adopt_ok=$("$CF_CLI_BIN" cloudflare disconnect --context "$adopt_proj/adopt" --config "$cfg" --confirm "$adopt_proj/adopt" --json 2>"$work/d-adopt-ok.err"); code=$?
expect_code "disconnect adopt fixture succeeds after kept tunnel completion path" 0 "$code" "$d_adopt_ok$(cat "$work/d-adopt-ok.err")"

#    8b (kept fixture): destroy keeps tunnel, then disconnect with only kept record preserves tunnel.
out=$("$CF_CLI_BIN" cloudflare connect --context "$kept_proj/kept" --config "$cfg" --confirm "$kept_proj/kept" --json 2>"$work/kept-conn.err"); code=$?
expect_code "connect kept-tunnel fixture succeeds" 0 "$code" "$out$(cat "$work/kept-conn.err")"
kept_deployed=1
out=$("$BIN" deploy "$app" --version "$WEB_V1_DIGEST" --project "$kept_proj" -e kept --config "$cfg" --manifest-dir "$work/kept/.kedgr" 2>&1); code=$?
expect_code "deploy web v1 on kept-tunnel fixture" 0 "$code" "$out"
out=$("$BIN" ingress apply --project "$kept_proj" -e kept --config "$cfg" --manifest-dir "$work/kept/.kedgr" 2>&1); code=$?
expect_code "apply ingress on kept-tunnel fixture" 0 "$code" "$out"
kept_ingress=$("$BIN" ingress status --project "$kept_proj" -e kept --config "$cfg" --json) || die "read kept fixture ingress status"
kept_tun_id=$(jq -er '.tunnel.id | select(type == "string" and length > 0)' <<<"$kept_ingress") || die "read kept fixture tunnel ID"
kept_tun_name="$kept_proj-tun-$nonce"
kept_target="$kept_tun_name-${kept_tun_id:0:8}-kept-by-kedgr"
fake_before=$(curl_local -f "http://$addr/_fake/state") || die "read created tunnel before preview"
jq -e --arg id "$kept_tun_id" --arg name "$kept_tun_name"   \
  '([.tunnels[] | select(.id == $id and .name == $name and .deleted_at == null)] | length == 1) and ([.writes[] | select(.kind == "tunnel_rename" and .target == $id)] | length == 0)' <<<"$fake_before" >/dev/null || die "created fixture must have one live working name and no rename writes"

preview=$("$BIN" destroy --project "$kept_proj" -e kept --config "$cfg" --confirm "$kept_proj/kept" --tunnel --dry-run --json) || die "preview created restricted destroy"
if jq -e --arg id "$kept_tun_id" --arg name "$kept_tun_name" --arg reason "$retained_reason" --arg notice "will rename the kept tunnel to $kept_target" \
  '.destroy.tunnel.id == $id and .destroy.tunnel.name == $name and .destroy.tunnel.delete == false and .destroy.tunnel.reasons == [$reason, $notice]' <<<"$preview" >/dev/null; then
  pass "restricted preview proposed exact target $kept_target for $kept_tun_id"
else
  fail "restricted preview target or reasons" "$preview"
fi
fake_preview=$(curl_local -f "http://$addr/_fake/state") || die "read created tunnel after preview"
jq -e --argjson before "$fake_before" '. == $before' <<<"$fake_preview" >/dev/null || die "restricted preview changed fake Cloudflare"
pass "restricted preview preserved full provider snapshot and made zero rename writes"

out=$("$BIN" destroy --project "$kept_proj" -e kept --config "$cfg" --confirm "$kept_proj/kept" --tunnel 2>&1); code=$?
expect_code "destroy kept-tunnel fixture under restricted credential succeeds" 0 "$code" "$out"
printf '%s\n' "$out" >"$work/kept-destroy.txt"
grep -Fx "  renamed kept tunnel $kept_tun_name to $kept_target" <<<"$out" || die "missing exact rename success step" "$out"
pass "renamed kept tunnel $kept_tun_name to $kept_target"
kept_deployed=""
st_kept=$("$CF_CLI_BIN" cloudflare status --context "$kept_proj/kept" --config "$cfg" --json) || die "status after created restricted destroy"
fake_renamed=$(curl_local -f "http://$addr/_fake/state") || die "read renamed tunnel"
if jq -e --arg id "$kept_tun_id" --arg name "$kept_target" '.kept_tunnel.id == $id and .kept_tunnel.name == $name' <<<"$st_kept" >/dev/null && \
  jq -e --arg id "$kept_tun_id" --arg name "$kept_target"     \
  '([.tunnels[] | select(.id == $id and .name == $name and .deleted_at == null)] | length == 1) and ([.writes[] | select(.kind == "tunnel_rename" and .target == $id)] | length == 1)' <<<"$fake_renamed" >/dev/null; then
  pass "fake and status agree on renamed tunnel $kept_target ($kept_tun_id), one PATCH"
else
  fail "confirmed renamed tunnel identity or write count" "$st_kept"
fi
out=$("$BIN" destroy --project "$kept_proj" -e kept --config "$cfg" --confirm "$kept_proj/kept" --tunnel 2>&1); code=$?
expect_code "repeat restricted destroy succeeds" 0 "$code" "$out"
fake_repeat=$(curl_local -f "http://$addr/_fake/state") || die "read provider after repeat destroy"
jq -e --argjson before "$fake_renamed" '. == $before' <<<"$fake_repeat" >/dev/null || die "repeat destroy changed provider or added another PATCH"
pass "repeat destroy preserved renamed name and made no second PATCH"
repeat_preview=$("$BIN" destroy --project "$kept_proj" -e kept --config "$cfg" --confirm "$kept_proj/kept" --tunnel --dry-run --json) || die "preview already renamed tunnel"
jq -e --arg id "$kept_tun_id" --arg name "$kept_target" --arg reason "$retained_reason" '.destroy.tunnel.id == $id and .destroy.tunnel.name == $name and .destroy.tunnel.reasons == [$reason]' <<<"$repeat_preview" >/dev/null || die "repeat preview proposed another rename" "$repeat_preview"

# The original working name is free; applying creates a fresh ID and clears the single kept record.
old_kept_id="$kept_tun_id"
old_kept_target="$kept_target"
kept_deployed=1
out=$("$BIN" deploy "$app" --version "$WEB_V1_DIGEST" --project "$kept_proj" -e kept --config "$cfg" --manifest-dir "$work/kept/.kedgr" 2>&1); code=$?
expect_code "redeploy kept fixture web app" 0 "$code" "$out"
out=$("$BIN" ingress apply --project "$kept_proj" -e kept --config "$cfg" --manifest-dir "$work/kept/.kedgr" 2>&1); code=$?
expect_code "reapply under working name creates fresh tunnel" 0 "$code" "$out"
fake_fresh=$(curl_local -f "http://$addr/_fake/state") || die "read provider after fresh apply"
kept_tun_id=$(jq -er --arg name "$kept_tun_name" '[.tunnels[] | select(.name == $name and .deleted_at == null)] | if length == 1 then .[0].id | select(type == "string" and length > 0) else error("expected one fresh tunnel") end' <<<"$fake_fresh") || die "capture one fresh tunnel ID"
st_fresh=$("$CF_CLI_BIN" cloudflare status --context "$kept_proj/kept" --config "$cfg" --json) || die "status after fresh apply"
if [ "$kept_tun_id" != "$old_kept_id" ] && jq -e --arg id "$old_kept_id" --arg name "$old_kept_target"   \
  '([.tunnels[] | select(.id == $id and .name == $name and .deleted_at == null)] | length == 1)' <<<"$fake_fresh" >/dev/null && \
  jq -e '.kept_tunnel == null' <<<"$st_fresh" >/dev/null; then
  pass "fresh tunnel $kept_tun_name ($kept_tun_id) replaced kept record; old $old_kept_target ($old_kept_id) remains"
else
  fail "fresh apply must preserve old renamed tunnel and clear kept record" "$fake_fresh"
fi
kept_target="$kept_tun_name-${kept_tun_id:0:8}-kept-by-kedgr"
out=$("$BIN" destroy --project "$kept_proj" -e kept --config "$cfg" --confirm "$kept_proj/kept" --tunnel 2>&1); code=$?
expect_code "destroy fresh tunnel before disconnect" 0 "$code" "$out"
grep -Fx "  renamed kept tunnel $kept_tun_name to $kept_target" <<<"$out" || die "missing fresh tunnel rename step" "$out"
pass "renamed kept tunnel $kept_tun_name to $kept_target"
kept_deployed=""
d_kept_text=$("$CF_CLI_BIN" cloudflare disconnect --context "$kept_proj/kept" --config "$cfg" --confirm "$kept_proj/kept" 2>"$work/d-kept.err"); code=$?
expect_code "disconnect with only a kept tunnel succeeds" 0 "$code" "$d_kept_text$(cat "$work/d-kept.err")"
if grep -Fx "  Kept tunnel:  $kept_target ($kept_tun_id)" <<<"$d_kept_text" && grep -q "destroy --tunnel" <<<"$d_kept_text"; then
  pass "disconnect with kept tunnel explained tunnel name, ID, and destroy --tunnel consequence"
else
  fail "disconnect kept-tunnel text explanation" "$d_kept_text"
fi
fake_kept=$(curl_local -f "http://$addr/_fake/state") || die "read fake state after kept-tunnel disconnect"
if jq -e --arg tid "$kept_tun_id" --arg name "$kept_target" --arg old "$old_kept_id" --arg oldname "$old_kept_target" \
  '([.tunnels[] | select(.id == $tid and .name == $name and .deleted_at == null)] | length == 1) and ([.tunnels[] | select(.id == $old and .name == $oldname and .deleted_at == null)] | length == 1)' <<<"$fake_kept" >/dev/null; then
  pass "disconnect with kept tunnel did not delete the tunnel in Cloudflare"
else
  fail "kept tunnel was deleted during disconnect" "$fake_kept"
fi
st_kept_after=$("$CF_CLI_BIN" cloudflare status --context "$kept_proj/kept" --config "$cfg" --json) || die "status after kept-tunnel disconnect"
if jq -e --arg tid "$kept_tun_id" --arg name "$kept_target" '.mode == "missing" and .kept_tunnel.id == $tid and .kept_tunnel.name == $name' <<<"$st_kept_after" >/dev/null; then
  pass "disconnect preserved kept_tunnel bookkeeping on agent"
else
  fail "kept_tunnel record after disconnect" "$st_kept_after"
fi

# 9. Exercise protected disconnect with its two approvals, lost deletion response, and repeated disconnect.
prot_disc_st0=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json) || die "status before protected disconnect"
prot_disc_id=$(jq -er '.current.id' <<<"$prot_disc_st0") || die "read protected disconnect token ID"
ap_before_disc=$("$BIN" approvals --all --project "$prot_proj" -e prot --config "$cfg" --json | jq 'length') || die "count approvals before protected disconnect"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 9 protected disconnect"
pd_hold=$("$CF_CLI_BIN" cloudflare disconnect --context "$prot_proj/prot" --config "$cfg_bot" --confirm "$prot_proj/prot" --json 2>"$work/pd-hold.err"); code=$?
expect_code "protected disconnect detach returns exitHeld (3)" 3 "$code" "$pd_hold$(cat "$work/pd-hold.err")"
pd_det_ap=$(jq -er '.held_approval_id' <<<"$pd_hold") || die "read protected detach approval ID"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after held detach"
if jq -e '[.[] | select(.Operation == "tokens_delete")] | length == 0' <<<"$calls" >/dev/null; then
  pass "held protected detach performed zero provider DELETE calls"
else
  fail "held protected detach deleted token" "$calls"
fi

out=$("$BIN" approve "$pd_det_ap" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "approve protected disconnect detach" 0 "$code" "$out"

# Inject a lost response AFTER provider DELETE commits on resume.
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg a "$acct_id" '{operation:"tokens_delete", account_id:$a, phase:"after", mode:"cut"}')" \
  "http://$addr/_fake/faults" >/dev/null || die "arm committed-DELETE cut for step 9"
pd_cut=$("$CF_CLI_BIN" cloudflare disconnect --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/pd-cut.err"); code=$?
expect_code "protected disconnect resume stops on lost provider DELETE response" 1 "$code" "$pd_cut$(cat "$work/pd-cut.err")"

pd_plain=$("$CF_CLI_BIN" cloudflare disconnect --context "$prot_proj/prot" --config "$cfg_bot" --resume 2>"$work/pd-plain.err"); code=$?
expect_code "plain disconnect --resume after lost DELETE refuses auto-clear" 1 "$code" "$pd_plain$(cat "$work/pd-plain.err")"
if grep -q -- "kedgr cloudflare disconnect --context $prot_proj/prot --config \"$cfg_bot\" --resume --mark-retired $prot_disc_id" <<<"$pd_plain"; then
  pass "lost deletion response guided operator to disconnect --resume --mark-retired"
else
  fail "missing disconnect --mark-retired guidance after lost deletion" "$pd_plain"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before step 9 --mark-retired"
pd_ack=$("$CF_CLI_BIN" cloudflare disconnect --context "$prot_proj/prot" --config "$cfg_bot" --resume --mark-retired "$prot_disc_id" --confirm "$prot_proj/prot" --json 2>"$work/pd-ack.err"); code=$?
expect_code "protected disconnect --mark-retired holds retirement acknowledgement (exit 3)" 3 "$code" "$pd_ack$(cat "$work/pd-ack.err")"
pd_ret_ap=$(jq -er '.held_approval_id' <<<"$pd_ack") || die "read protected disconnect retirement approval ID"
[ "$pd_ret_ap" != "$pd_det_ap" ] || die "disconnect retirement approval ID must differ from detach approval ID"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "calls during step 9 --mark-retired"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 0) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "protected disconnect --mark-retired issued zero provider DELETE or POST"
else
  fail "unexpected provider mutations during protected disconnect --mark-retired" "$calls"
fi

out=$("$BIN" approve "$pd_ret_ap" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "approve protected disconnect retirement acknowledgement" 0 "$code" "$out"

pd_done=$("$CF_CLI_BIN" cloudflare disconnect --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/pd-done.err"); code=$?
expect_code "protected disconnect final resume succeeds" 0 "$code" "$pd_done$(cat "$work/pd-done.err")"
ap_after_disc=$("$BIN" approvals --all --project "$prot_proj" -e prot --config "$cfg" --json | jq 'length') || die "count approvals after protected disconnect"
expect_eq "protected disconnect created exactly two approvals" "$((ap_before_disc + 2))" "$ap_after_disc"

st_prot_disc=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json) || die "protected status after disconnect"
if jq -e '.mode == "missing" and .current == null and .previous == null' <<<"$st_prot_disc" >/dev/null; then
  pass "protected disconnect completed with exact two approvals and cleared credential state"
else
  fail "protected status after disconnect" "$st_prot_disc"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before repeated disconnect"
pd_rep=$("$CF_CLI_BIN" cloudflare disconnect --context "$prot_proj/prot" --config "$cfg_bot" --json 2>"$work/pd-rep.err"); code=$?
expect_code "repeated completed disconnect is harmless" 0 "$code" "$pd_rep$(cat "$work/pd-rep.err")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "calls during repeated disconnect"
if jq -e '[.[] | select(.Operation == "tokens_create" or .Operation == "tokens_delete")] | length == 0' <<<"$calls" >/dev/null; then
  pass "repeated completed disconnect performed zero provider mutations"
else
  fail "repeated disconnect mutated provider" "$calls"
fi

# 10. Doctor and monitoring against active, near-expiry, disabled, and unavailable
#     fixture credentials, waiting for observed check events (never sleeps).
monitor_eval_count() {
  if [ -f "$mon_events" ]; then
    wc -l <"$mon_events" | tr -d ' '
  else
    echo 0
  fi
}

monitor_events_after() {
  local start=$1
  [ -f "$mon_events" ] || return 1
  tail -n "+$((start + 1))" "$mon_events" | jq -s '.'
}

check_monitor_state() {
  local want_state=$1 want_substr=${2:-} rows
  rows=$(adm checks --json 2>/dev/null) || return 1
  jq -e --arg st "$want_state" --arg sub "$want_substr" '
    any(.[]; .name == "cloudflare_token" and .state == $st and ($sub == "" or (.detail | contains($sub))))
  ' <<<"$rows" >/dev/null
}

monitor_eval_reached() {
  local start=$1 want_state=$2 want_substr=${3:-} evs
  evs=$(monitor_events_after "$start") || return 1
  jq -e --arg st "$want_state" --arg sub "$want_substr" '
    any(.[]; .stored_state == $st and ($sub == "" or (.stored_detail | contains($sub))))
  ' <<<"$evs" >/dev/null || return 1
  check_monitor_state "$want_state" "$want_substr"
}

assert_two_failure_threshold() {
  local label=$1 start=$2 want_raw=$3 evs
  evs=$(monitor_events_after "$start") || { fail "$label two-failure threshold" "no monitor events"; return 1; }
  if jq -e --arg raw "$want_raw" '
    ([to_entries[] | select(.value.raw_state == $raw and .value.streak == 1 and .value.stored_state == "ok") | .key] | first) as $first_ok |
    ([to_entries[] | select(.value.raw_state == $raw and .value.streak == 2 and .value.stored_state == $raw) | .key] | first) as $second_changed |
    ($first_ok != null and $second_changed != null and $second_changed == ($first_ok + 1))
  ' <<<"$evs" >/dev/null; then
    pass "$label respected two-failure monitor threshold"
  else
    fail "$label two-failure threshold" "$evs"
  fi
}

patch_managed_token() {
  local status=$1 exp=${2:-} body
  if [ -n "$exp" ]; then
    body=$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a "$acct_id" --arg id "$child_id" --arg st "$status" --arg exp "$exp" '{
      client_id: $cid,
      grant_id: "grant-138-patch",
      redirect_uri: $cb,
      scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
      accounts: [$a],
      token_fixtures: [{account_id: $a, id: $id, status: $st, expires_on: $exp}]
    }') || return 1
  else
    body=$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a "$acct_id" --arg id "$child_id" --arg st "$status" '{
      client_id: $cid,
      grant_id: "grant-138-patch",
      redirect_uri: $cb,
      scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
      accounts: [$a],
      token_fixtures: [{account_id: $a, id: $id, status: $st, expires_on: ""}]
    }') || return 1
  fi
  curl_local -f -X POST -H 'Content-Type: application/json' -d "$body" "http://$addr/_fake/oauth" >/dev/null
}

eval_before=$(monitor_eval_count)
wait_for "monitor observes active cloudflare_token check" monitor_eval_reached "$eval_before" "ok" "accepted" || die "monitor did not observe ok cloudflare_token"
pass "monitoring observed active managed cloudflare_token check"

doc_active=$(adm doctor --json 2>"$work/doc-active.err"); code=$?
expect_code "doctor --json with active managed credential" 0 "$code" "$doc_active$(cat "$work/doc-active.err")"
if jq -e 'any(.checks[]; .name == "cloudflare_token" and .ok == true and .detail == "accepted")' <<<"$doc_active" >/dev/null; then
  pass "doctor reports active unlimited managed credential as accepted"
else
  fail "doctor active managed credential" "$doc_active"
fi

# Near-expiry (5 days out): monitor (after 2 evaluations) and doctor warn with managed rotate guidance.
near_exp=$(date -u -d '+5 days' '+%Y-%m-%dT%H:%M:%SZ')
eval_before=$(monitor_eval_count)
patch_managed_token "active" "$near_exp" || die "set near expiry on managed token"

wait_for "monitor observes near-expiry warning" monitor_eval_reached "$eval_before" "warning" "kedgr cloudflare rotate --context $PROJECT/$ENVN" || die "monitor did not transition to near-expiry warning"
assert_two_failure_threshold "near-expiry" "$eval_before" "warning"
pass "monitoring observed near-expiry warning with rotate --context guidance"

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

# Recover to active before testing disabled so the two-failure threshold starts cleanly from ok.
eval_before=$(monitor_eval_count)
patch_managed_token "active" "" || die "restore active before disabled test"
wait_for "monitor recovers to ok before disabled test" monitor_eval_reached "$eval_before" "ok" "accepted" || die "monitor did not recover to ok before disabled test"

# Disabled credential: monitor (after 2 evaluations) and doctor report refusal with managed rotate guidance.
eval_before=$(monitor_eval_count)
patch_managed_token "disabled" "" || die "disable managed token"

wait_for "monitor observes disabled critical state" monitor_eval_reached "$eval_before" "critical" "kedgr cloudflare rotate --context $PROJECT/$ENVN" || die "monitor did not transition to disabled critical"
assert_two_failure_threshold "disabled" "$eval_before" "critical"
pass "monitoring observed disabled credential refusal with rotate --context guidance"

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

# Restore active unlimited credential, wait for monitor recovery, then arm sustained 503 outage on tokens_verify.
eval_before=$(monitor_eval_count)
patch_managed_token "active" "" || die "restore active managed token"
wait_for "monitor recovers to ok before outage test" monitor_eval_reached "$eval_before" "ok" "accepted" || die "monitor did not recover to ok before outage"

eval_before=$(monitor_eval_count)
outage_fault=$(jq -cn --arg a "$acct_id" '{operation:"tokens_verify", account_id:$a, phase:"before", mode:"status", status:503}') || die "build outage fault"
for _ in $(seq 1 20); do
  curl_local -f -X POST -H 'Content-Type: application/json' -d "$outage_fault" "http://$addr/_fake/faults" >/dev/null || die "arm 503 verify outage"
done

wait_for "monitor observes unavailable unknown state" monitor_eval_reached "$eval_before" "unknown" "could not be asked:" || die "monitor did not transition to unavailable unknown"
assert_two_failure_threshold "unavailable" "$eval_before" "unknown"
pass "monitoring observed unavailable verify as unknown without treating it as refusal"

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

# Clear remaining outage faults and verify both monitor and doctor recover to accepted.
eval_before=$(monitor_eval_count)
curl_local -f -X DELETE "http://$addr/_fake/faults" >/dev/null || die "clear verify outage faults"
wait_for "monitor recovers to accepted after outage" monitor_eval_reached "$eval_before" "ok" "accepted" || die "monitor did not recover after outage"
pass "monitoring recovered to ok after Cloudflare verify outage cleared"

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

eval_before=$(monitor_eval_count)
wait_for "monitor evaluates cloudflare_token after local OAuth logout" monitor_eval_reached "$eval_before" "ok" "accepted" || die "monitor did not evaluate cloudflare_token after logout"
pass "monitoring continues evaluating cloudflare_token after local OAuth logout"

calls=$(curl_local -f "http://$addr/_fake/calls") || die "read fake calls after post-logout checks"
if jq -e '[.[] | select(.Operation == "authorize" or .Operation == "exchange" or .Operation == "refresh" or .Operation == "revoke")] | length == 0' <<<"$calls" >/dev/null; then
  pass "OAuth endpoints received zero requests during post-logout status, deploy, ingress reads, and doctor"
else
  fail "unexpected OAuth calls after logout" "$calls"
fi

finish
