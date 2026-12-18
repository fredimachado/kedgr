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
image_imported=""

die() { fail "$1" "${2:-}"; finish; }

start_mon_agent() { BIN="$mon_bin" start_agent; }
stop_mon_agent() { BIN="$mon_bin" stop_agent; }

build_monitor_overlay_agent() {
  local build_home
  build_home=$(getent passwd "$(id -u)" | cut -d: -f6) || return 1
  [ -n "$build_home" ] || return 1
  python3 - "$SRC" "$work" "$mon_events" <<'PYMON' || return 1
import json
from pathlib import Path
import sys

src, work_dir, events_path = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
overlay = {}

cred_src = src / "internal/agent/credentialchecks.go"
cred_text = cred_src.read_text(encoding="utf-8")
before_interval = "\tcredentialInterval = 10 * time.Minute"
after_interval = "\tcredentialInterval = time.Second"
assert cred_text.count(before_interval) == 1, "credentialInterval not found"
cred_dst = work_dir / "credentialchecks.go"
cred_dst.write_text(cred_text.replace(before_interval, after_interval, 1), encoding="utf-8")
overlay[str(cred_src)] = str(cred_dst)

mon_src = src / "internal/monitor/monitor.go"
mon_text = mon_src.read_text(encoding="utf-8")
changes = {
    '"errors"': '"encoding/json"\n\t"errors"\n\t"os"',
    '\t\tm.notify(ctx, t, now, changes)\n': f'''\t\tm.notify(ctx, t, now, changes)
\t\tif t.name == "cloudflare_token" {{
\t\t\tm.mu.Lock()
\t\t\tcurState, curDetail, curStreak := t.cur.State, t.cur.Detail, t.streak
\t\t\tm.mu.Unlock()
\t\t\tf, err := os.OpenFile({json.dumps(events_path)}, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
\t\t\tif err != nil {{ panic(err) }}
\t\t\tencErr := json.NewEncoder(f).Encode(map[string]any{{
\t\t\t\t"name": t.name,
\t\t\t\t"raw_state": res.State,
\t\t\t\t"stored_state": curState,
\t\t\t\t"stored_detail": curDetail,
\t\t\t\t"streak": curStreak,
\t\t\t}})
\t\t\tcloseErr := f.Close()
\t\t\tif encErr != nil {{ panic(encErr) }}
\t\t\tif closeErr != nil {{ panic(closeErr) }}
\t\t}}
''',
}
for before, after in changes.items():
    assert mon_text.count(before) == 1, before
    mon_text = mon_text.replace(before, after, 1)
mon_dst = work_dir / "monitor.go"
mon_dst.write_text(mon_text, encoding="utf-8")
overlay[str(mon_src)] = str(mon_dst)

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
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$acct_id" -token-file "$manual_file" -zones life.example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "lifecycle fake ready" grep -Eq "$serving" "$cf_log" || die "start lifecycle fake"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | head -n 1)
[ -n "$addr" ] || die "read lifecycle fake address"

cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure lifecycle OAuth runtime"

build_monitor_overlay_agent || die "build monitor overlay agent"

stop_agent || die "stop agent before configuring fake Cloudflare"
cp -a "$RUN/state" "$RUN/state.live" || die "backup live state"
state_moved=1
agent_changed=1
jq --arg url "http://$addr/client/v4" '.cloudflare_api_url = $url' "$RUN/agent.json" >"$RUN/agent.json.new" || die "update agent.json"
chmod 600 "$RUN/agent.json.new"
mv -f "$RUN/agent.json.new" "$RUN/agent.json"
start_mon_agent >/dev/null || die "start agent with fake Cloudflare"
mon_agent_started=1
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

wait_for "monitor observes active cloudflare_token check" monitor_eval_reached 0 "ok" "accepted" || die "monitor did not observe ok cloudflare_token"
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
