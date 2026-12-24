#!/bin/bash
# 143-cloudflare-use-manual replaces a managed Cloudflare token with one the operator supplies while ingress is live,
# on a protected environment: disconnect and secret set still refuse the managed token, a token without the needed reads
# is refused, a valid one is held, approved and used at once for publishing, and disconnect --resume retires the
# previous token. The tunnel, connector, DNS record and app stay the same, and the supplied values appear nowhere.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

nonce=$(openssl rand -hex 6) || exit 1
acct_id="acct-man-$nonce"
client_id="000000000000000000000000000000a1"
proj="$PROJECT-usemanual-$nonce"
envn="live"
ref="$proj/$envn"
network="$proj-$envn"
service="$proj-$envn-web-main"
connector="$proj-$envn-ingress-connector"
host="app-$nonce.example.com"
second_host="second-$nonce.example.com"
repo="$REG/$PROJECT-$ENVN-cfmanual-$nonce/cloudflared"
tag="$repo:fake"

work=$(mktemp -d "$RUN/cf-manual.XXXXXX") || exit 1
checkout="$work/checkout"
outputs="$work/outputs"
mkdir -p "$checkout/.kedgr" "$outputs" "$work/state" || exit 1
cf_pid="$work/fakecloudflare-143.pid"
cf_log="$LOG/fakecloudflare-143.log"
cfg="$work/config.json"
cfg_bot="$work/config-bot.json"

login_pid=""
fake_started=""
agent_changed=""
deployed=""
network_created=""
image_imported=""

die() { fail "$1" "${2:-}"; finish; }

connector_tasks_gone() {
  local inventory
  inventory=$(container_image_inventory) &&
    jq -e --arg image "$1" 'all(.[]; .ImageID != $image)' <<<"$inventory" >/dev/null
}

cleanup() {
  local code=$? image
  if [ -n "$login_pid" ] && kill -0 "$login_pid" 2>/dev/null; then
    kill -TERM "$login_pid" 2>/dev/null || :
    wait "$login_pid" 2>/dev/null || :
  fi
  if [ -n "$deployed" ]; then
    "$BIN" destroy --project "$proj" -e "$envn" --config "$cfg" --confirm "$ref" --tunnel >/dev/null 2>&1 || :
  fi
  if [ -n "$agent_changed" ]; then
    stop_agent >/dev/null 2>&1 || :
    cp "$work/agent.before" "$RUN/agent.json" || echo "could not restore agent configuration" >&2
    if [ "$code" -eq 0 ]; then start_agent >/dev/null 2>&1 || echo "could not restart restored agent" >&2; fi
  fi
  if [ -n "$fake_started" ]; then stop_proc "$cf_pid" "$CF_BIN" || :; fi
  if [ -n "$image_imported" ] && image=$(d image inspect --format '{{.Id}}' "$tag" 2>/dev/null) &&
    wait_for "connector task containers removed" connector_tasks_gone "$image"; then
    d image rm "$tag" >/dev/null 2>&1 || :
  fi
  if [ -n "$network_created" ]; then d network rm "$network" >/dev/null 2>&1 || :; fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT

# run_step NAME WANT_CODE COMMAND [ARGS]: runs COMMAND, leaves its output in $out, and keeps it for the final leak check.
steps=0
run_step() {
  local name=$1 want=$2 code
  shift 2
  steps=$((steps + 1))
  "$@" >"$outputs/$steps.out" 2>"$outputs/$steps.err"
  code=$?
  out=$(cat "$outputs/$steps.out" "$outputs/$steps.err")
  expect_code "$name" "$want" "$code" "$out"
}

# human and bot run kedgr with the operator's admin token and the agent-marked admin token. on_env adds the target.
human() { "$CF_CLI_BIN" "$@" --config "$cfg"; }
bot() { "$CF_CLI_BIN" "$@" --config "$cfg_bot"; }
on_env() { local who=$1 cmd=$2; shift 2; "$who" "$cmd" "$@" --project "$proj" -e "$envn"; }
cf_status() { human cloudflare status --context "$ref" --json; }
fake_state() { curl_local -f "http://$addr/_fake/state"; }
reset_calls() { curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset fake calls"; }
count_calls() { curl_local -f "http://$addr/_fake/calls" | jq --arg op "$1" '[.[] | select(.Operation == $op)] | length'; }

# identities prints what the replacement must not change: tunnel, DNS record, connector and app, with their containers.
identities() {
  local ing records conn app conn_task app_task
  ing=$(on_env human ingress status --json | jq -er '.tunnel.id') || return 1
  records=$(fake_state | jq -ec --arg h "$host" '[.records["example.com"][] | select(.name == $h) | {id, content}] | select(length == 1)') || return 1
  conn=$(d service inspect "$connector" --format '{{.ID}}') || return 1
  app=$(d service inspect "$service" --format '{{.ID}}') || return 1
  conn_task=$(d ps --no-trunc -q --filter "label=com.docker.swarm.service.name=$connector") || return 1
  app_task=$(d ps --no-trunc -q --filter "label=com.docker.swarm.service.name=$service") || return 1
  [ -n "$ing" ] && [ -n "$conn" ] && [ -n "$app" ] && [ -n "$conn_task" ] && [ -n "$app_task" ] || return 1
  printf '%s|%s|%s|%s|%s|%s\n' "$ing" "$records" "$conn" "$app" "$conn_task" "$app_task"
}

expect_unchanged() {
  local now
  now=$(identities) || { fail "$1" "could not read the published resources"; return; }
  expect_eq "$1" "$published" "$now"
}

write_checkout() {
  local hostnames=$1
  cat >"$checkout/.kedgr/kedgr.yml" <<YML
project: $proj
network: $network
ingress:
  cloudflare:
    account_id: $acct_id
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $proj-$envn
    image: $pinned
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        health: {test: ["CMD", "true"], interval: 2s, timeout: 2s, start_period: 1s, retries: 3}
        hostnames: [$hostnames]
YML
}

# 1. Fake Cloudflare, a pinned fake connector and one protected environment on the running agent.
refuse_existing_fixture_name service "$service" || die "reserve web service name"
refuse_existing_fixture_name service "$connector" || die "reserve connector service name"
mkdir -p "$work/stage/usr/local/bin" || die "create connector stage"
install -m 755 "$CFD_BIN" "$work/stage/usr/local/bin/cloudflared" || die "stage fake cloudflared"
tar -C "$work/stage" -cf "$work/connector.tar" usr/local/bin/cloudflared || die "pack connector"
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.cfmanual=$FIXTURE_ID.$nonce" "$work/connector.tar" "$tag" >/dev/null || die "import connector image"
image_imported=1
d push "$tag" >"$LOG/cfmanual-143-push.log" || die "push connector image"
pinned=$(d image inspect "$tag" | jq -er --arg prefix "$repo@sha256:" \
  '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die "read pinned connector digest"

openssl rand -hex 24 >"$work/fake-token" || die "create fake API token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$acct_id" -token-file "$work/fake-token" -zones example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "fake Cloudflare ready" grep -Eq "$serving" "$cf_log" || die "start fake Cloudflare"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
[ -n "$addr" ] || die "read fake Cloudflare address"
cloudflare_oauth_runtime "http://$addr" files || die "configure OAuth runtime"

agent_url=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url' "$RUN/admin.json") || die "read agent URL"
generated=$("$BIN" agent token --project "$proj" -e "$envn" --name human --scope admin) || die "generate human token"
human_entry=$(sed -n '3p' <<<"$generated")
KEDGR_CF143_HUMAN=$(sed -n 's/^token: //p' <<<"$generated")
generated=$("$BIN" agent token --project "$proj" -e "$envn" --name bot --scope admin --agent) || die "generate bot token"
bot_entry=$(sed -n '3p' <<<"$generated")
KEDGR_CF143_BOT=$(sed -n 's/^token: //p' <<<"$generated")
[ -n "$KEDGR_CF143_HUMAN" ] && [ -n "$KEDGR_CF143_BOT" ] || die "read generated tokens"
export KEDGR_CF143_HUMAN KEDGR_CF143_BOT
openssl rand 32 >"$work/key" || die "create environment key"

cp "$RUN/agent.json" "$work/agent.before" || die "back up agent configuration"
stop_agent || die "stop agent before adding the environment"
agent_changed=1
jq --arg url "http://$addr/client/v4" --arg p "$proj" --arg e "$envn" --arg d "$work/state" --arg k "$work/key" \
  --argjson human "$human_entry" --argjson bot "$bot_entry" '
  .cloudflare_api_url = $url
  | .environments += [{project:$p, environment:$e, protected:true, state_dir:$d, key_file:$k, tokens:[$human, $bot]}]
' "$work/agent.before" >"$RUN/agent.json" || die "add protected environment"
create_environment_network "$network" || die "create environment network"
network_created=1
start_agent >/dev/null || die "start agent with the protected environment"

for who in HUMAN BOT; do
  file=$cfg
  [ "$who" = HUMAN ] || file=$cfg_bot
  jq -n --arg p "$proj" --arg e "$envn" --arg u "$agent_url" --arg v "KEDGR_CF143_$who" \
    '{projects: {($p): {environments: {($e): {url: $u, token_env: $v}}}}}' >"$file" || die "write CLI config"
done
write_checkout "$host" || die "write checkout"
human context link --manifest-dir "$checkout/.kedgr" >/dev/null || die "link checkout"

# oauth_fixture EXTRA: configures the fake's grant, and adds EXTRA (a JSON object) to the request.
oauth_fixture() {
  jq -cn --arg cid "$client_id" --arg cb "$callback" --arg a "$acct_id" --argjson extra "$1" '{
    client_id: $cid, grant_id: "grant-143", redirect_uri: $cb,
    scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
    accounts: [$a], account_fixtures: [{id: $a, name: "Manual account"}]
  } + $extra' | curl_local -f -X POST -H 'Content-Type: application/json' --data-binary @- "http://$addr/_fake/oauth" >/dev/null
}

"$CF_CLI_BIN" cloudflare login --permissions dns --no-browser --json >"$work/login.out" 2>"$work/login.err" </dev/null &
login_pid=$!
wait_for "login start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/' "$work/login.err" || die "read login start link"
start=$(grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/login.err" | sed -n '1p')
callback=${start#http://}
callback="http://${callback%%/*}/oauth/callback"
oauth_fixture '{}' || die "configure fake grant"
cb_status=$(curl_local -L -o /dev/null -w '%{http_code}' "$start") || die "complete login"
expect_eq "login callback" 200 "$cb_status"
wait "$login_pid"; code=$?; login_pid=""
expect_code "login succeeds" 0 "$code" "$(cat "$work/login.out" "$work/login.err")"

# 2. Publish on a managed credential.
run_step "connect the environment" 0 human cloudflare connect --context "$ref" --confirm "$ref" --json
deployed=1
run_step "deploy the app" 0 on_env human deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$checkout/.kedgr"
run_step "publish with the managed credential" 0 on_env human ingress apply --manifest-dir "$checkout/.kedgr"
before=$(cf_status) || die "status before the replacement"
old_id=$(jq -er 'select(.mode == "managed") | .current.id' <<<"$before") || die "read managed token ID" "$before"
zone_id=$(jq -er '.required_zone_ids | select(length == 1) | .[0]' <<<"$before") || die "read recorded zone" "$before"
published=$(identities) || die "record published resources"

# 3. The ordinary ways to change the credential still refuse.
run_step "disconnect refuses while ingress is live" 1 human cloudflare disconnect --context "$ref" --confirm "$ref"
expect_contains "disconnect names the dependency" "$out" "cannot disconnect managed Cloudflare credential while dependencies remain"

weak_value=$(openssl rand -hex 24) && first_value=$(openssl rand -hex 24) && second_value=$(openssl rand -hex 24) || die "create supplied tokens"
tokens=$(jq -cn --arg a "$acct_id" --arg z "$zone_id" --arg weak "$weak_value" --arg first "$first_value" --arg second "$second_value" '
  def allow($resource; $groups): {effect: "allow", permission_groups: [$groups[] | {id: .}], resources: {($resource): "*"}};
  def tunnel: allow("com.cloudflare.api.account." + $a; ["10000000000000000000000000000001"]);
  def zone: allow("com.cloudflare.api.account.zone." + $z; ["10000000000000000000000000000002", "10000000000000000000000000000003"]);
  {token_fixtures: [
    {account_id: $a, name: "operator weak", value: $weak, policies: [tunnel]},
    {account_id: $a, name: "operator first", value: $first, policies: [tunnel, zone]},
    {account_id: $a, name: "operator second", value: $second, policies: [tunnel, zone]}
  ]}') || die "build supplied token fixtures"
oauth_fixture "$tokens" || die "create the operator's tokens at the fake"
printf '%s' "$weak_value" >"$work/weak"
printf '%s\n' "$first_value" >"$work/first"
printf '%s\r\n' "$second_value" >"$work/second"

run_step "secret set refuses the managed name" 1 on_env human secret set CF_TOKEN <"$work/first"
expect_contains "secret set names the command to use" "$out" "kedgr cloudflare use-manual"

# 4. A token that cannot read the zone changes nothing, and neither does a request without confirmation.
run_step "use-manual needs --confirm for a piped token" 1 human cloudflare use-manual --context "$ref" <"$work/first"
expect_contains "the refusal names --confirm" "$out" "requires --confirm $ref"
run_step "a token without zone access is refused" 1 human cloudflare use-manual --context "$ref" --confirm "$ref" <"$work/weak"
expect_contains "the refusal names the permissions" "$out" "lacks required permissions"
now=$(cf_status) || die "status after the refusals"
expect_eq "refusals left the managed credential" "$(jq -c '[.mode, .revision, .current.id]' <<<"$before")" "$(jq -c '[.mode, .revision, .current.id]' <<<"$now")"

# 5. An agent-marked token's request is held, shows no value, and changes nothing until a person approves it.
reset_calls
run_step "the replacement is held for approval" 3 bot cloudflare use-manual --context "$ref" --confirm "$ref" --json <"$work/first"
held_id=$(jq -er 'select(.outcome_state == "held" and .outcome_action == "replace_manual") | .held_approval_id' "$outputs/$steps.out") || die "read replacement approval" "$out"
run_step "list the held replacement" 0 on_env human approvals --all --json
expect_contains "the plan names the managed token" "$out" "$old_id"
now=$(cf_status) || die "status while held"
expect_eq "the held request changed nothing" "managed $old_id" "$(jq -r '"\(.mode) \(.current.id)"' <<<"$now")"
expect_eq "the held request read no DNS records" 0 "$(count_calls dns_records)"
# Reading the status makes the agent verify the managed token, so only another token's verification counts.
verified=$(curl_local -f "http://$addr/_fake/calls" | jq --arg old "$old_id" '[.[] | select(.Operation == "tokens_verify" and .TokenID != $old)] | length')
expect_eq "the held request verified no supplied token" 0 "$verified"
run_step "approve the replacement" 0 on_env human approve "$held_id"

now=$(cf_status) || die "status after the replacement"
if jq -e --arg old "$old_id" '.mode == "pending" and .previous.id == $old and .current == null and .action_required == "retire_previous" and (.dependencies | index("ingress") != null)' <<<"$now" >/dev/null; then
  pass "the managed token awaits retirement with ingress live"
else
  fail "status after the replacement" "$now"
fi
expect_eq "the replacement deleted no token" 0 "$(count_calls tokens_delete)"
expect_unchanged "the replacement left tunnel, DNS record, connector and app"

# 6. The supplied token publishes, and an ordinary secret set can replace it before the retirement.
write_checkout "$host, $second_host" || die "write second hostname"
run_step "deploy a second hostname" 0 on_env human deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$checkout/.kedgr"
run_step "publish it with the supplied token" 0 on_env human ingress apply --manifest-dir "$checkout/.kedgr"
records=$(fake_state) || die "read fake records"
if jq -e --arg h "$second_host" 'any(.records["example.com"][]; .name == $h)' <<<"$records" >/dev/null; then
  pass "the supplied token published a second hostname"
else
  fail "the second hostname has no DNS record" "$records"
fi
run_step "secret set replaces the supplied token" 0 on_env human secret set CF_TOKEN <"$work/second"
published=$(identities) || die "record published resources before the retirement"

# 7. disconnect --resume deletes only the previous managed token, through a second approval.
reset_calls
run_step "the retirement is held for approval" 3 bot cloudflare disconnect --context "$ref" --resume --confirm "$ref" --json
retire_id=$(jq -er '.held_approval_id' "$outputs/$steps.out") || die "read retirement approval" "$out"
run_step "approve the retirement" 0 on_env human approve "$retire_id"
run_step "finish the retirement" 0 bot cloudflare disconnect --context "$ref" --resume --confirm "$ref"
expect_eq "the ending names both tokens" "The previous managed Cloudflare token of $ref was retired.
The manual token in CF_TOKEN stays in use." "$(cat "$outputs/$steps.out")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after the retirement"
expect_eq "only the previous token was deleted, once" "[\"$old_id\"]" "$(jq -c '[.[] | select(.Operation == "tokens_delete") | .TokenID]' <<<"$calls")"
now=$(cf_status) || die "status after the retirement"
expect_eq "the environment uses a manual token" "manual CF_TOKEN" "$(jq -r '"\(.mode) \(.secret_name)"' <<<"$now")"
expect_unchanged "the retirement left tunnel, DNS record, connector and app"

write_checkout "$host" || die "remove second hostname"
run_step "deploy without the second hostname" 0 on_env human deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$checkout/.kedgr"
run_step "publish with the manual token after the retirement" 0 on_env human ingress apply --manifest-dir "$checkout/.kedgr"
records=$(fake_state) || die "read fake records after the retirement"
if jq -e --arg h "$host" --arg gone "$second_host" '[.records["example.com"][].name] | index($h) != null and index($gone) == null' <<<"$records" >/dev/null; then
  pass "the manual token still manages DNS records"
else
  fail "DNS records after the retirement" "$records"
fi

# 8. No supplied value in any output, log, agent state or local attempt.
printf '%s\n' "$weak_value" "$first_value" "$second_value" >"$work/values"
leaks=$(grep -rlaFf "$work/values" "$outputs" "$LOG/agent.log" "$work/state" "$KEDGR_E2E_CLOUDFLARE_STATE_DIR" "$cfg" "$cfg_bot" 2>&1); code=$?
expect_code "no supplied token in outputs, logs, state or local files" 1 "$code" "$leaks"

finish
