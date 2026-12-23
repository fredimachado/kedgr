#!/bin/bash
# 137-cloudflare-connect exercises end-to-end Cloudflare connect across multiple
# linked contexts and accounts, no-op repeat connects, manual-to-managed migration
# preserving ingress identities, a held ingress apply whose account source the
# migration changes, protected agent-token hold and approval,
# interrupted creation/transfer --resume reconciliation with orphan safety, and
# post-logout agent independence.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

nonce=$(openssl rand -hex 6)
owner="$FIXTURE_ID.$nonce"
acct_main="acct-main-$nonce"
acct_second="acct-sec-$nonce"
client_id="000000000000000000000000000000a1"
shop_proj="${PROJECT}-s"
blog_proj="${PROJECT}-b"
api_proj="${PROJECT}-a"
prot_proj="${PROJECT}-p"
rec_proj="${PROJECT}-r"
app="web"
service="$PROJECT-$ENVN-$app-main"
connector="$PROJECT-$ENVN-ingress-connector"
repo="$REG/$PROJECT-$ENVN-cfconn-$nonce/cloudflared"
tag="$repo:fake"

work=$(mktemp -d "$RUN/cf-connect.XXXXXX") || exit 1
empty_dir="$work/empty"
mkdir -p "$empty_dir" || exit 1
manual_file="$work/manual-token"
cf_pid="$RUN/fakecloudflare-137.pid"
cf_log="$LOG/fakecloudflare-137.log"

login_pid=""
proxy_pid=""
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
  if [ -n "$proxy_pid" ] && kill -0 "$proxy_pid" 2>/dev/null; then
    kill -TERM "$proxy_pid" 2>/dev/null || :
    wait "$proxy_pid" 2>/dev/null || :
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
       image=$(jq -er --arg owner "$owner" '.[0] | select(.Config.Labels["kedgr.e2e.cfconnect"] == $owner) | .Id' <<<"$out" 2>/dev/null); then
      if wait_for 'connector task containers removed' connector_tasks_gone "$image"; then
        d image rm "$tag" >/dev/null 2>&1 || :
      fi
    fi
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT

# 1. Start the real single-node Swarm agent, fake Cloudflare, and fake connector
#    using scenario 100's image import and ownership checks.
refuse_existing_fixture_name service "$service" || die "reserve web service name"
refuse_existing_fixture_name service "$connector" || die "reserve connector service name"
images=$(d images --format '{{.Repository}}:{{.Tag}}') || die "list existing images"
if grep -Fxq -- "$tag" <<<"$images"; then die "reserve connector image tag" "$tag already exists"; fi

mkdir -p "$work/stage/usr/local/bin" || die "create connector stage dir"
install -m 755 "$CFD_BIN" "$work/stage/usr/local/bin/cloudflared" || die "install fake cloudflared"
tar -C "$work/stage" -cf "$work/connector.tar" usr/local/bin/cloudflared || die "pack connector tar"
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.cfconnect=$owner" "$work/connector.tar" "$tag" >/dev/null || die "import connector image"
image_imported=1
d push "$tag" >"$LOG/cfconnect-137-push.log" || die "push connector image"
pinned=$(d image inspect "$tag" | jq -er --arg prefix "$repo@sha256:" \
  '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die "read pinned connector digest"

(umask 077; openssl rand -hex 24 >"$manual_file") || die "create manual fake token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$acct_main" -token-file "$manual_file" -zones migrate.example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "connect fake ready" grep -Eq "$serving" "$cf_log" || die "start connect fake"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
[ -n "$addr" ] || die "read connect fake address"

cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure connect OAuth runtime"

# Configure isolated environments on the single-node Swarm agent alongside the main environment.
stop_agent || die "stop agent before configuring isolated environments"
cp -a "$RUN/state" "$RUN/state.live" || die "backup live state"
state_moved=1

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

shop_gen=$(gen_agent_token "$shop_proj" prod admin) || die "generate shop token"
export KEDGR_CF137_SHOP_TOKEN=$(printf '%s\n' "$shop_gen" | sed -n '1p')
shop_entry=$(printf '%s\n' "$shop_gen" | sed -n '2p')

blog_gen=$(gen_agent_token "$blog_proj" prod admin) || die "generate blog token"
export KEDGR_CF137_BLOG_TOKEN=$(printf '%s\n' "$blog_gen" | sed -n '1p')
blog_entry=$(printf '%s\n' "$blog_gen" | sed -n '2p')

api_gen=$(gen_agent_token "$api_proj" staging admin) || die "generate api token"
export KEDGR_CF137_API_TOKEN=$(printf '%s\n' "$api_gen" | sed -n '1p')
api_entry=$(printf '%s\n' "$api_gen" | sed -n '2p')

prot_human_gen=$(gen_agent_token "$prot_proj" prot human) || die "generate prot human token"
export KEDGR_CF137_PROT_HUMAN=$(printf '%s\n' "$prot_human_gen" | sed -n '1p')
prot_human_entry=$(printf '%s\n' "$prot_human_gen" | sed -n '2p')

prot_agent_gen=$(gen_agent_token "$prot_proj" prot bot --agent) || die "generate prot agent token"
export KEDGR_CF137_PROT_AGENT=$(printf '%s\n' "$prot_agent_gen" | sed -n '1p')
prot_agent_entry=$(printf '%s\n' "$prot_agent_gen" | sed -n '2p')

rec_cut_gen=$(gen_agent_token "$rec_proj" cut admin) || die "generate rec cut token"
export KEDGR_CF137_REC_CUT=$(printf '%s\n' "$rec_cut_gen" | sed -n '1p')
rec_cut_entry=$(printf '%s\n' "$rec_cut_gen" | sed -n '2p')

rec_rej_human_gen=$(gen_agent_token "$rec_proj" rej human) || die "generate rec rej human token"
export KEDGR_CF137_REC_REJ_HUMAN=$(printf '%s\n' "$rec_rej_human_gen" | sed -n '1p')
rec_rej_human_entry=$(printf '%s\n' "$rec_rej_human_gen" | sed -n '2p')

rec_rej_agent_gen=$(gen_agent_token "$rec_proj" rej bot --agent) || die "generate rec rej agent token"
export KEDGR_CF137_REC_REJ_AGENT=$(printf '%s\n' "$rec_rej_agent_gen" | sed -n '1p')
rec_rej_agent_entry=$(printf '%s\n' "$rec_rej_agent_gen" | sed -n '2p')

rec_lost_gen=$(gen_agent_token "$rec_proj" lost admin) || die "generate rec lost token"
export KEDGR_CF137_REC_LOST=$(printf '%s\n' "$rec_lost_gen" | sed -n '1p')
rec_lost_entry=$(printf '%s\n' "$rec_lost_gen" | sed -n '2p')

for sub in shop blog api prot reccut recrej reclost; do
  mkdir -p "$work/state-$sub" || die "mkdir state-$sub"
  openssl rand 32 >"$work/key-$sub" || die "generate key-$sub"
  chmod 600 "$work/key-$sub"
done

agent_changed=1
jq --arg url "http://$addr/client/v4" --arg mp "$PROJECT" --arg me "$ENVN" \
  --arg sp "$shop_proj" --argjson se "$shop_entry" --arg sd "$work/state-shop" --arg sk "$work/key-shop" \
  --arg bp "$blog_proj" --argjson be "$blog_entry" --arg bd "$work/state-blog" --arg bk "$work/key-blog" \
  --arg ap "$api_proj" --argjson ae "$api_entry" --arg ad "$work/state-api" --arg ak "$work/key-api" \
  --arg pp "$prot_proj" --argjson ph "$prot_human_entry" --argjson pa "$prot_agent_entry" --arg pd "$work/state-prot" --arg pk "$work/key-prot" \
  --arg rp "$rec_proj" --argjson rc "$rec_cut_entry" --arg rcd "$work/state-reccut" --arg rck "$work/key-reccut" \
  --argjson rrh "$rec_rej_human_entry" --argjson rra "$rec_rej_agent_entry" --arg rrd "$work/state-recrej" --arg rrk "$work/key-recrej" \
  --argjson rl "$rec_lost_entry" --arg rld "$work/state-reclost" --arg rlk "$work/key-reclost" '
  .cloudflare_api_url = $url |
  .environments |= map(if .project == $mp and .environment == $me then .protected = true else . end) |
  .environments += [
    {project:$sp, environment:"prod", state_dir:$sd, key_file:$sk, tokens:[$se]},
    {project:$bp, environment:"prod", state_dir:$bd, key_file:$bk, tokens:[$be]},
    {project:$ap, environment:"staging", state_dir:$ad, key_file:$ak, tokens:[$ae]},
    {project:$pp, environment:"prot", protected:true, state_dir:$pd, key_file:$pk, tokens:[$ph, $pa]},
    {project:$rp, environment:"cut", state_dir:$rcd, key_file:$rck, tokens:[$rc]},
    {project:$rp, environment:"rej", protected:true, state_dir:$rrd, key_file:$rrk, tokens:[$rrh, $rra]},
    {project:$rp, environment:"lost", state_dir:$rld, key_file:$rlk, tokens:[$rl]}
  ]
' "$RUN/agent.json" >"$RUN/agent.json.new" || die "update agent.json"
chmod 600 "$RUN/agent.json.new"
mv -f "$RUN/agent.json.new" "$RUN/agent.json"
start_agent >/dev/null || die "start agent with multi-environment config"
pass "agent running with isolated environments and fake Cloudflare"

# 2. Prepare linked contexts across isolated agent targets, multiple accounts and zones,
#    and complete one browser-free OAuth login.
agent_url=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url' "$RUN/admin.json") || die "read agent URL"
main_token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$RUN/admin.json") || die "read main token env"

cfg="$work/config.json"
cfg_bot="$work/config-bot.json"
jq -n --arg mp "$PROJECT" --arg me "$ENVN" --arg mte "$main_token_env" \
  --arg sp "$shop_proj" --arg bp "$blog_proj" --arg ap "$api_proj" --arg pp "$prot_proj" --arg rp "$rec_proj" --arg u "$agent_url" '{
  projects: {
    ($mp): {environments: {($me): {url: $u, token_env: $mte}}},
    ($sp): {environments: {"prod": {url: $u, token_env: "KEDGR_CF137_SHOP_TOKEN"}}},
    ($bp): {environments: {"prod": {url: $u, token_env: "KEDGR_CF137_BLOG_TOKEN"}}},
    ($ap): {environments: {"staging": {url: $u, token_env: "KEDGR_CF137_API_TOKEN"}}},
    ($pp): {environments: {"prot": {url: $u, token_env: "KEDGR_CF137_PROT_HUMAN"}}},
    ($rp): {environments: {
      "cut": {url: $u, token_env: "KEDGR_CF137_REC_CUT"},
      "rej": {url: $u, token_env: "KEDGR_CF137_REC_REJ_HUMAN"}
    }}
  }
}' >"$cfg" || die "write CLI config"
jq -n --arg pp "$prot_proj" --arg rp "$rec_proj" --arg u "$agent_url" '{
  projects: {
    ($pp): {environments: {"prot": {url: $u, token_env: "KEDGR_CF137_PROT_AGENT"}}},
    ($rp): {environments: {"rej": {url: $u, token_env: "KEDGR_CF137_REC_REJ_AGENT"}}}
  }
}' >"$cfg_bot" || die "write bot CLI config"

write_env_checkout() {
  local dir=$1 proj=$2 acct=$3 host=$4
  mkdir -p "$dir/.kedgr" || return 1
  cat <<YML >"$dir/.kedgr/kedgr.yml"
project: $proj
network: $NETWORK
ingress:
  cloudflare:
    account_id: $acct
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $proj-tun-$nonce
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

write_env_checkout "$work/shop" "$shop_proj" "$acct_main" "shop.example.com" || die "write shop checkout"
# shop's Cloudflare block holds only the image: connect finds the account and uses the default secret name.
sed -i '/^    \(account_id\|api_token_secret\|dns\|tunnel\):/d' "$work/shop/.kedgr/kedgr.yml" || die "reduce shop to an image-only block"
shop_before=$(sha256sum "$work/shop/.kedgr/kedgr.yml") || die "hash shop manifest"
write_env_checkout "$work/blog" "$blog_proj" "$acct_main" "blog.blog.test" || die "write blog checkout"
write_env_checkout "$work/api" "$api_proj" "$acct_second" "api.other.test" || die "write api checkout"
write_env_checkout "$work/prot" "$prot_proj" "$acct_second" "prot.other.test" || die "write prot checkout"
write_env_checkout "$work/rec" "$rec_proj" "$acct_main" "shop.example.com" || die "write rec checkout"

for pair in "shop:$cfg" "blog:$cfg" "api:$cfg" "prot:$cfg" "prot:$cfg_bot" "rec:$cfg" "rec:$cfg_bot"; do
  name=${pair%%:*}
  cfile=${pair#*:}
  out=$("$CF_CLI_BIN" context link --config "$cfile" --manifest-dir "$work/$name" 2>&1); code=$?
  expect_code "link $name checkout" 0 "$code" "$out"
done

"$CF_CLI_BIN" cloudflare login --permissions dns --no-browser --json >"$work/login.out" 2>"$work/login.err" </dev/null &
login_pid=$!
wait_for "connect login start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/' "$work/login.err" || die "capture connect start link"
start=$(grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/login.err" | sed -n '1p')
cb_host=${start#http://}; cb_host=${cb_host%%/*}
payload=$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a1 "$acct_main" --arg a2 "$acct_second" '{
  client_id: $cid,
  grant_id: "grant-137",
  redirect_uri: $cb,
  scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
  accounts: [$a1, $a2],
  account_fixtures: [{id: $a1, name: "Main account"}, {id: $a2, name: "Second account"}],
  zone_fixtures: [
    {account_id: $a1, name: "example.com"},
    {account_id: $a1, name: "blog.test"},
    {account_id: $a2, name: "other.test"}
  ]
}') || die "build connect fixtures"
curl_local -f -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/oauth" >/dev/null || die "seed connect fixtures"
location() { curl_local -o /dev/null -D - "$1" | tr -d '\r' | sed -En 's/^[Ll]ocation: (.*)$/\1/p' | sed -n '1p'; }
authorize=$(location "$start") || die "open connect start link"
callback=$(location "$authorize") || die "authorize connect login"
curl_local -f "$callback" >/dev/null || die "complete connect callback"
wait "$login_pid"; code=$?; login_pid=""
expect_code "single headless OAuth login succeeds" 0 "$code" "$(cat "$work/login.out")"

# 3. From an empty directory connect shop/prod, blog/prod and api/staging.
#    Inspect three different child IDs, one authorization and exact policies.
zones_inv=$("$CF_CLI_BIN" cloudflare zones --json) || die "read zone inventory"
z_shop=$(jq -er --arg a "$acct_main" '.zones[] | select(.account_id == $a and .name == "example.com") | .id' <<<"$zones_inv") || die "resolve example.com zone ID"
z_blog=$(jq -er --arg a "$acct_main" '.zones[] | select(.account_id == $a and .name == "blog.test") | .id' <<<"$zones_inv") || die "resolve blog.test zone ID"
z_api=$(jq -er --arg a "$acct_second" '.zones[] | select(.account_id == $a and .name == "other.test") | .id' <<<"$zones_inv") || die "resolve other.test zone ID"
[ "$z_shop" != "$z_blog" ] || die "shop and blog zones must be distinct"

cd "$empty_dir" || die "enter empty directory"
out=$("$CF_CLI_BIN" cloudflare connect --context "$shop_proj/prod" --config "$cfg" --dry-run --json 2>"$work/preview.err"); code=$?
expect_code "preview of an image-only block succeeds" 0 "$code" "$out$(cat "$work/preview.err")"
if jq -e --arg a "$acct_main" '.planned_action == "create" and .cloudflare_account.id == $a and .target_secret == "CLOUDFLARE_API_TOKEN"' <<<"$out" >/dev/null; then
  pass "preview plans a new credential in the discovered account under the default secret"
else
  fail "image-only preview" "$out"
fi
for ctx in "$shop_proj/prod" "$blog_proj/prod" "$api_proj/staging"; do
  out=$("$CF_CLI_BIN" cloudflare connect --context "$ctx" --config "$cfg" --confirm "$ctx" --json 2>"$work/conn.err"); code=$?
  expect_code "connect $ctx succeeds" 0 "$code" "$out$(cat "$work/conn.err")"
  if jq -e '.outcome_state == "connected" and .credential_installed == true and .credential_confirmed == true' <<<"$out" >/dev/null; then
    pass "connect $ctx confirmed installation"
  else
    fail "connect $ctx outcome" "$out"
  fi
done

st_shop=$("$CF_CLI_BIN" cloudflare status --context "$shop_proj/prod" --config "$cfg" --json) || die "status shop"
st_blog=$("$CF_CLI_BIN" cloudflare status --context "$blog_proj/prod" --config "$cfg" --json) || die "status blog"
st_api=$("$CF_CLI_BIN" cloudflare status --context "$api_proj/staging" --config "$cfg" --json) || die "status api"
if jq -e --arg a "$acct_main" '.secret_name == "CLOUDFLARE_API_TOKEN" and .current.account_id == $a' <<<"$st_shop" >/dev/null; then
  pass "image-only shop holds its credential in the discovered account under the default secret"
else
  fail "image-only shop status" "$st_shop"
fi
id_shop=$(jq -er '.current.id' <<<"$st_shop") || die "shop child ID"
id_blog=$(jq -er '.current.id' <<<"$st_blog") || die "blog child ID"
id_api=$(jq -er '.current.id' <<<"$st_api") || die "api child ID"
if [ "$id_shop" != "$id_blog" ] && [ "$id_shop" != "$id_api" ] && [ "$id_blog" != "$id_api" ]; then
  pass "three connected environments received three distinct child token IDs"
else
  fail "child token IDs must be distinct" "shop=$id_shop blog=$id_blog api=$id_api"
fi
assert_exact_policy() {
  local label=$1 doc=$2 acct=$3 zone=$4
  if jq -e --arg a "$acct" --arg z "$zone" '
    .mode == "managed" and
    .current.account_id == $a and
    .current.zone_ids == [$z] and
    .current.policy.account_id == $a and
    (.current.policy.policies | sort_by(.resource)) == ([
      {resource: ("com.cloudflare.api.account." + $a), group_ids: ["10000000000000000000000000000001"]},
      {resource: ("com.cloudflare.api.account.zone." + $z), group_ids: ["10000000000000000000000000000002", "10000000000000000000000000000003"]}
    ] | sort_by(.resource))
  ' <<<"$doc" >/dev/null; then
    pass "$label carries exact account, zone ID, and permission groups"
  else
    fail "$label exact policy check" "$doc"
  fi
}
assert_exact_policy "shop/prod" "$st_shop" "$acct_main" "$z_shop"
assert_exact_policy "blog/prod" "$st_blog" "$acct_main" "$z_blog"
assert_exact_policy "api/staging" "$st_api" "$acct_second" "$z_api"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after 3 connects"
if jq -e '([.[] | select(.Operation == "authorize")] | length == 1) and ([.[] | select(.Operation == "tokens_create")] | length == 3)' <<<"$calls" >/dev/null; then
  pass "three connects used one OAuth authorization and three token creations"
else
  fail "call counts after 3 connects" "$calls"
fi

# 4. Repeat every connection; assert no additional token POSTs.
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before repeats"
for ctx in "$shop_proj/prod" "$blog_proj/prod" "$api_proj/staging"; do
  out=$("$CF_CLI_BIN" cloudflare connect --context "$ctx" --config "$cfg" --confirm "$ctx" --json 2>"$work/repeat.err"); code=$?
  expect_code "repeat connect $ctx is no-op" 0 "$code" "$out$(cat "$work/repeat.err")"
  if jq -e '.outcome_state == "noop" and .credential_confirmed == true' <<<"$out" >/dev/null; then
    pass "repeat connect $ctx reported noop"
  else
    fail "repeat connect $ctx outcome" "$out"
  fi
done
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after repeats"
if jq -e '[.[] | select(.Operation == "tokens_create" or .Operation == "tokens_delete")] | length == 0' <<<"$calls" >/dev/null; then
  pass "repeat connections sent zero additional token POSTs or DELETEs"
else
  fail "repeat connections mutated tokens" "$calls"
fi
shop_after=$(sha256sum "$work/shop/.kedgr/kedgr.yml") || die "rehash shop manifest"
expect_eq "connect leaves the image-only manifest byte-identical" "$shop_before" "$shop_after"

# 5. Apply ingress on a preexisting manual environment, record tunnel/DNS/connector/app
#    identities, migrate to a managed credential, and verify all identities match.
cat <<YML | write_manifest
project: $PROJECT
network: $NETWORK
ingress:
  cloudflare:
    account_id: $acct_main
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $PROJECT-$ENVN-mig-$nonce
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
          - app.migrate.example.com
YML

out=$(adm secret set CF_TOKEN <"$manual_file" 2>&1); code=$?
expect_code "seed preexisting manual CF_TOKEN" 0 "$code" "$out"
web_deployed=1
out=$(adm deploy "$app" --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy web v1 before migration" 0 "$code" "$out"
ingress_applied=1
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1); code=$?
expect_code "apply ingress with manual CF_TOKEN" 0 "$code" "$out"

out=$("$CF_CLI_BIN" context link --config "$cfg" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "link manual migration checkout" 0 "$code" "$out"

ing_before=$(adm ingress status --json) || die "ingress status before migration"
fake_before=$(curl_local -f "http://$addr/_fake/state") || die "fake state before migration"
tun_id_before=$(jq -er '.tunnel.id' <<<"$ing_before") || die "tunnel ID before"
tun_name_before=$(jq -er '.tunnel.name' <<<"$ing_before") || die "tunnel name before"
dns_id_before=$(jq -er '.records["migrate.example.com"][] | select(.name == "app.migrate.example.com") | .id' <<<"$fake_before") || die "DNS record ID before"
conn_svc_before=$(d service inspect "$connector" --format '{{.ID}}') || die "connector service ID before"
app_svc_before=$(d service inspect "$service" --format '{{.ID}}') || die "app service ID before"

# An AI agent asks for an apply without account_id. The held plan names the applied account.
printf 'ingress:\n  cloudflare:\n    account_id: null\n' >"$MAN/kedgr.$ENVN.yml" || die "omit the account in the overlay"
make_ciadmin || die "make an agent admin token"
out=$(cia ingress apply --manifest-dir "$MAN" 2>&1); code=$?
expect_code "agent-token ingress apply without account_id is held" 3 "$code" "$out"
ingress_approval=$(sed -n 's/^held for approval: \([^ ]*\) .*/\1/p' <<<"$out" | sed -n '1p')
[ -n "$ingress_approval" ] || die "the held apply names its approval" "$out"
approvals=$(adm approvals --json) || die "list approvals as JSON"
if jq -e --arg id "$ingress_approval" --arg a "$acct_main" '.[] | select(.id == $id) | .plan.ingress |
  .account_id == $a and .account_source == "applied_ingress"' <<<"$approvals" >/dev/null; then
  pass "JSON approvals name the applied account and its source"
else
  fail "JSON approvals account" "$approvals"
fi
out=$(adm approvals 2>&1); code=$?
expect_code "approvals list the held ingress apply" 0 "$code" "$out"
expect_contains "approvals name the applied account and its source" "$out" "  Cloudflare account $acct_main (applied_ingress)"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before migration"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$cfg" --confirm "$PROJECT/$ENVN" --json 2>"$work/mig.err"); code=$?
expect_code "manual-to-managed migration succeeds" 0 "$code" "$out$(cat "$work/mig.err")"
if jq -e '.outcome_state == "connected" and .outcome_action == "migrate" and .external_token_left_alone == true and .credential_confirmed == true' <<<"$out" >/dev/null; then
  pass "migration confirmed and left external token alone"
else
  fail "migration outcome JSON" "$out"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after migration"
if jq -e '[.[] | select(.Operation == "tokens_delete")] | length == 0' <<<"$calls" >/dev/null; then
  pass "migration deleted zero external provider tokens"
else
  fail "migration deleted a token" "$calls"
fi

ing_after=$(adm ingress status --json) || die "ingress status after migration"
fake_after=$(curl_local -f "http://$addr/_fake/state") || die "fake state after migration"
expect_eq "tunnel ID preserved across migration" "$tun_id_before" "$(jq -er '.tunnel.id' <<<"$ing_after")"
expect_eq "tunnel name preserved across migration" "$tun_name_before" "$(jq -er '.tunnel.name' <<<"$ing_after")"
expect_eq "DNS record ID preserved across migration" "$dns_id_before" "$(jq -er '.records["migrate.example.com"][] | select(.name == "app.migrate.example.com") | .id' <<<"$fake_after")"
expect_eq "connector service ID preserved across migration" "$conn_svc_before" "$(d service inspect "$connector" --format '{{.ID}}')"
expect_eq "app service ID preserved across migration" "$app_svc_before" "$(d service inspect "$service" --format '{{.ID}}')"

# The account now comes from the managed credential, so the held apply no longer matches its plan.
out=$(adm approve "$ingress_approval" 2>&1); code=$?
if [ "$code" -eq 0 ]; then fail "the ingress apply held before the migration is refused" "$out"; else pass "the ingress apply held before the migration is refused"; fi
expect_contains "the refusal names the changed plan" "$out" "the plan changed since it was requested; ask for a new request"
out=$(adm ingress apply --manifest-dir "$MAN" --dry-run --json 2>"$work/source.err"); code=$?
expect_code "preview without account_id after migration" 0 "$code" "$out$(cat "$work/source.err")"
if jq -e --arg a "$acct_main" '.ingress | .account_id == $a and .account_source == "credential"' <<<"$out" >/dev/null; then
  pass "the preview after migration takes the account from the credential"
else
  fail "account source after migration" "$out"
fi
rm -f "$MAN/kedgr.$ENVN.yml" || die "restore the account in the manifest"

# 6. Use a protected agent token for first connection: verify one held installation,
#    approve it, and establish success through status with no second write.
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before protected hold"
out=$("$CF_CLI_BIN" cloudflare connect --context "$prot_proj/prot" --config "$cfg_bot" --confirm "$prot_proj/prot" --json 2>"$work/held.err"); code=$?
expect_code "protected agent-token connect returns exitHeld (3)" 3 "$code" "$out$(cat "$work/held.err")"
approval_id=$(jq -er '.held_approval_id' <<<"$out") || die "read held approval ID"
[ -n "$approval_id" ] || die "non-empty approval ID"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after hold"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 1) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "held protected connect created one token and deleted none"
else
  fail "calls after held connect" "$calls"
fi

out=$("$BIN" approve "$approval_id" --project "$prot_proj" -e prot --config "$cfg" 2>&1); code=$?
expect_code "human admin approves held Cloudflare installation" 0 "$code" "$out"

out=$("$CF_CLI_BIN" cloudflare connect --context "$prot_proj/prot" --config "$cfg_bot" --resume --json 2>"$work/prot-res.err"); code=$?
expect_code "resume after approval confirms installation" 0 "$code" "$out$(cat "$work/prot-res.err")"
if jq -e '.outcome_state == "connected" and .credential_installed == true and .credential_confirmed == true' <<<"$out" >/dev/null; then
  pass "resume settled approved installation cleanly"
else
  fail "resume outcome after approval" "$out"
fi

st_prot=$("$CF_CLI_BIN" cloudflare status --context "$prot_proj/prot" --config "$cfg" --json 2>"$work/prot-st.err"); code=$?
expect_code "protected status after approval succeeds" 0 "$code" "$st_prot$(cat "$work/prot-st.err")"
if jq -e '.mode == "managed" and .revision == 1 and .current != null and (.checks | length >= 3) and all(.checks[]; .state == "ok")' <<<"$st_prot" >/dev/null; then
  pass "approved installation verified healthy through status"
else
  fail "protected status after approval" "$st_prot"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after approval"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 1) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "approval and resume completed installation with zero second token creation"
else
  fail "unexpected extra token mutation after approval/resume" "$calls"
fi

# 7. Exercise committed creation cut, mismatched candidate, lost/approved transfer,
#    rejected approval, and concurrent operator conflict with --resume and call-order checks.

# 7a. Committed creation cut -> unconfirmed --resume refuses deletion -> confirmed --resume deletes orphan.
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before committed cut"
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg a "$acct_main" '{operation:"tokens_create", account_id:$a, phase:"after", mode:"cut"}')" \
  "http://$addr/_fake/faults" >/dev/null || die "arm committed create cut"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/cut" --config "$cfg" --confirm "$rec_proj/cut" --json 2>"$work/cut.err"); code=$?
expect_code "committed create cut returns uncertain error (exit 1)" 1 "$code" "$out$(cat "$work/cut.err")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after committed cut"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 1) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "committed create cut sent exactly one create POST and zero deletes"
else
  fail "unexpected calls on committed create cut" "$calls"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before unconfirmed resume"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/cut" --config "$cfg" --resume --json 2>"$work/cut-unconf.err"); code=$?
expect_code "unconfirmed --resume refuses automatic orphan deletion" 1 "$code" "$out$(cat "$work/cut-unconf.err")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after unconfirmed resume"
if jq -e '[.[] | select(.Operation == "tokens_delete")] | length == 0' <<<"$calls" >/dev/null; then
  pass "unconfirmed --resume performed zero token deletions"
else
  fail "unconfirmed --resume deleted a token" "$calls"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before confirmed orphan resume"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/cut" --config "$cfg" --resume --confirm "$rec_proj/cut" --json 2>"$work/cut-res.err"); code=$?
expect_code "confirmed --resume cleans up uniquely proven orphan" 0 "$code" "$out$(cat "$work/cut-res.err")"
if jq -e '.outcome_state == "cleaned" and .credential_installed == false and .credential_confirmed == false' <<<"$out" >/dev/null; then
  pass "confirmed orphan cleanup reported cleaned state without claiming value recovery"
else
  fail "unexpected orphan cleanup JSON" "$out"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after orphan cleanup"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 0) and ([.[] | select(.Operation == "tokens_list" or .Operation == "tokens_get" or .Operation == "tokens_delete") | .Operation] == ["tokens_list", "tokens_get", "tokens_delete"])' <<<"$calls" >/dev/null; then
  pass "orphan recovery followed exact tokens_list -> tokens_get -> tokens_delete call order"
else
  fail "unexpected orphan recovery call order" "$calls"
fi

# 7b & 8. Mismatched/insufficiently proven same-name token is never deleted.
rm -rf "$KEDGR_E2E_CLOUDFLARE_STATE_DIR/attempts"
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg a "$acct_main" '{operation:"tokens_create", account_id:$a, phase:"before", mode:"cut"}')" \
  "http://$addr/_fake/faults" >/dev/null || die "arm before-create cut"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/cut" --config "$cfg" --confirm "$rec_proj/cut" --json 2>"$work/precut.err"); code=$?
expect_code "before-create cut leaves saved attempt" 1 "$code" "$out$(cat "$work/precut.err")"
attempt_file=$(find "$KEDGR_E2E_CLOUDFLARE_STATE_DIR/attempts" -name '*.json' | sed -n '1p')
[ -n "$attempt_file" ] || die "expected saved attempt file after before-create cut"
attempt_name=$(jq -er '.Name' "$attempt_file") || die "read attempt token name"
ext_tok_id="ext-same-name-$nonce"
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a1 "$acct_main" --arg a2 "$acct_second" --arg id "$ext_tok_id" --arg name "$attempt_name" '{
    client_id: $cid,
    grant_id: "grant-137-seed",
    redirect_uri: $cb,
    scopes: ["account-settings.read", "zone.read", "account-api-tokens.write", "argotunnel.write", "dns.write", "offline_access"],
    accounts: [$a1, $a2],
    token_fixtures: [{account_id: $a1, id: $id, name: $name, provisioner_id: "000000000000000000000000000000ff"}]
  }')" \
  "http://$addr/_fake/oauth" >/dev/null || die "seed same-name external token"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before mismatched candidate resume"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/cut" --config "$cfg" --resume --confirm "$rec_proj/cut" --json 2>"$work/mismatch.err"); code=$?
expect_code "insufficiently proven same-name token blocks automatic cleanup" 1 "$code" "$out$(cat "$work/mismatch.err")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after mismatched candidate resume"
if jq -e '([.[] | select(.Operation == "tokens_delete")] | length == 0) and ([.[] | select(.Operation == "tokens_list" or .Operation == "tokens_get") | .Operation] == ["tokens_list", "tokens_get"])' <<<"$calls" >/dev/null; then
  pass "insufficiently proven same-name token was inspected and never deleted"
else
  fail "mismatched candidate calls" "$calls"
fi
rm -f "$attempt_file"

# 7c. Rejected approval -> confirmed --resume deletes unused candidate.
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before rejected approval flow"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/rej" --config "$cfg_bot" --confirm "$rec_proj/rej" --json 2>"$work/rej-hold.err"); code=$?
expect_code "protected connect for rejection flow returns exitHeld (3)" 3 "$code" "$out$(cat "$work/rej-hold.err")"
rej_approval_id=$(jq -er '.held_approval_id' <<<"$out") || die "read rejection flow approval ID"
out=$("$BIN" reject "$rej_approval_id" --project "$rec_proj" -e rej --config "$cfg" 2>&1); code=$?
expect_code "human admin rejects held Cloudflare installation" 0 "$code" "$out"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before rejected resume"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/rej" --config "$cfg_bot" --resume --confirm "$rec_proj/rej" --json 2>"$work/rej-res.err"); code=$?
expect_code "confirmed --resume after rejected approval cleans up candidate" 0 "$code" "$out$(cat "$work/rej-res.err")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after rejected resume"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 0) and ([.[] | select(.Operation == "tokens_get" or .Operation == "tokens_delete") | .Operation] == ["tokens_get", "tokens_delete"])' <<<"$calls" >/dev/null; then
  pass "rejected approval --resume verified candidate and deleted it without creating another"
else
  fail "unexpected calls on rejected approval resume" "$calls"
fi

# 7d. Concurrent operator conflict: Operator B commits a candidate at rev 0 while
#     Operator A wins rev 0->1; Operator B --resume deletes ONLY loser B and preserves winner A.
op_b_state="$work/state-op-b"
cp -a "$KEDGR_E2E_CLOUDFLARE_STATE_DIR" "$op_b_state" || die "copy OAuth state for operator B"
rm -rf "$op_b_state/attempts"
curl_local -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --arg a "$acct_main" '{operation:"tokens_create", account_id:$a, phase:"after", mode:"cut"}')" \
  "http://$addr/_fake/faults" >/dev/null || die "arm operator B create cut"
out=$(KEDGR_E2E_CLOUDFLARE_STATE_DIR="$op_b_state" "$CF_CLI_BIN" cloudflare connect --context "$rec_proj/cut" --config "$cfg" --confirm "$rec_proj/cut" --json 2>"$work/opb-cut.err"); code=$?
expect_code "operator B leaves candidate attempt at revision 0" 1 "$code" "$out$(cat "$work/opb-cut.err")"

out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/cut" --config "$cfg" --confirm "$rec_proj/cut" --json 2>"$work/opa-win.err"); code=$?
expect_code "operator A wins installation at revision 1" 0 "$code" "$out$(cat "$work/opa-win.err")"
st_winner=$("$CF_CLI_BIN" cloudflare status --context "$rec_proj/cut" --config "$cfg" --json) || die "read winner status"
winner_id=$(jq -er '.current.id' <<<"$st_winner") || die "read winner token ID"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before operator B resume"
out=$(KEDGR_E2E_CLOUDFLARE_STATE_DIR="$op_b_state" "$CF_CLI_BIN" cloudflare connect --context "$rec_proj/cut" --config "$cfg" --resume --confirm "$rec_proj/cut" --json 2>"$work/opb-res.err"); code=$?
expect_code "operator B --resume cleans up losing candidate only" 0 "$code" "$out$(cat "$work/opb-res.err")"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after operator B resume"
if jq -e --arg win "$winner_id" '([.[] | select(.Operation == "tokens_delete")] | length == 1) and ([.[] | select(.Operation == "tokens_delete") | .TokenID] | .[0] != $win)' <<<"$calls" >/dev/null; then
  pass "concurrent loser --resume deleted only its own losing token and preserved winner"
else
  fail "concurrent loser resume calls" "$calls"
fi
st_winner_after=$("$CF_CLI_BIN" cloudflare status --context "$rec_proj/cut" --config "$cfg" --json) || die "re-read winner status"
if jq -e --arg win "$winner_id" '.mode == "managed" and .current.id == $win and all(.checks[]; .state == "ok")' <<<"$st_winner_after" >/dev/null; then
  pass "concurrent winner remains installed and healthy after loser cleanup"
else
  fail "winner unhealthy after loser cleanup" "$st_winner_after"
fi

# 7e. Real lost agent installation response after commit: forward POST /secrets to the
#     real agent, verify HTTP 200 commit, drop the response (plus the immediate follow-up
#     status probe), then reconcile via --resume and assert revision == 1 and zero extra writes.
lost_status_file="$work/lost-proxy.status"
rm -f "$lost_status_file"
coproc LOST_PROXY { exec python3 - "$agent_url" "$lost_status_file" 2>"$work/lost-proxy.log" <<'PY'
import http.server, sys, urllib.request, urllib.error

upstream_base, status_path = sys.argv[1].rstrip("/"), sys.argv[2]
state = {"cut_post": True, "cut_next_status": False}

class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _forward(self):
        path_only = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else None
        if self.command == "GET" and path_only.endswith("/cloudflare/credential") and state["cut_next_status"]:
            state["cut_next_status"] = False
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            msg = b'{"code":"unavailable","message":"transient status loss"}'
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
            return

        req = urllib.request.Request(upstream_base + self.path, data=body, method=self.command)
        for k, v in self.headers.items():
            if k.lower() not in ("host", "content-length", "connection"):
                req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                code, resp_body, ctype = resp.status, resp.read(), resp.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as exc:
            code, resp_body, ctype = exc.code, exc.read(), exc.headers.get("Content-Type", "application/json")

        if self.command == "POST" and self.path.endswith("/secrets") and state["cut_post"]:
            state["cut_post"] = False
            state["cut_next_status"] = True
            with open(status_path, "w") as fh:
                fh.write(str(code))
            # Drop the response after the real agent has already committed.
            self.close_connection = True
            return

        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        self.wfile.write(resp_body)

    def do_GET(self):
        self._forward()

    def do_POST(self):
        self._forward()

    def do_DELETE(self):
        self._forward()

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
print(srv.server_port, flush=True)
srv.serve_forever()
PY
}
proxy_pid=$LOST_PROXY_PID
IFS= read -r proxy_port <&"${LOST_PROXY[0]}" || die "start lost-response proxy"
cfg_lost="$work/config-lost.json"
jq -n --arg rp "$rec_proj" --arg u "http://127.0.0.1:$proxy_port" '{
  projects: {
    ($rp): {environments: {"lost": {url: $u, token_env: "KEDGR_CF137_REC_LOST"}}}
  }
}' >"$cfg_lost" || die "write lost-response CLI config"
out=$("$CF_CLI_BIN" context link --config "$cfg_lost" --manifest-dir "$work/rec" 2>&1); code=$?
expect_code "link lost-response checkout" 0 "$code" "$out"

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before lost agent response"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/lost" --config "$cfg_lost" --confirm "$rec_proj/lost" --json 2>"$work/lost-conn.err"); code=$?
expect_code "lost agent installation response returns uncertain error (exit 1)" 1 "$code" "$out$(cat "$work/lost-conn.err")"
expect_eq "real agent committed HTTP 200 before response was cut" "200" "$(cat "$lost_status_file" 2>/dev/null || true)"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after lost agent response"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 1) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "lost agent response left one created token and zero deletes"
else
  fail "unexpected calls on lost agent response" "$calls"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before lost-response resume"
out=$("$CF_CLI_BIN" cloudflare connect --context "$rec_proj/lost" --config "$cfg_lost" --resume --json 2>"$work/lost-res.err"); code=$?
expect_code "resume settles committed lost agent installation cleanly" 0 "$code" "$out$(cat "$work/lost-res.err")"
if jq -e '.outcome_state == "connected" and .credential_installed == true and .credential_confirmed == true' <<<"$out" >/dev/null; then
  pass "resume confirmed lost agent installation from authoritative status"
else
  fail "lost-response resume JSON" "$out"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after lost-response resume"
if jq -e '([.[] | select(.Operation == "tokens_create")] | length == 0) and ([.[] | select(.Operation == "tokens_delete")] | length == 0)' <<<"$calls" >/dev/null; then
  pass "lost-response resume performed zero unintended provider token mutations"
else
  fail "unexpected provider mutations during lost-response resume" "$calls"
fi
st_lost=$("$CF_CLI_BIN" cloudflare status --context "$rec_proj/lost" --config "$cfg_lost" --json) || die "status after lost-response resume"
if jq -e '.mode == "managed" and .revision == 1 and all(.checks[]; .state == "ok")' <<<"$st_lost" >/dev/null; then
  pass "lost-response installation remained at revision 1 with healthy checks"
else
  fail "status after lost-response resume" "$st_lost"
fi

# 9. Log out locally and perform a deployment and ingress operation through the ordinary agent.
#    Observe continued service, working connector, and zero OAuth requests from the agent.
out=$("$CF_CLI_BIN" cloudflare logout --json 2>"$work/logout.err"); code=$?
expect_code "local Cloudflare logout succeeds" 0 "$code" "$out$(cat "$work/logout.err")"
st_local=$("$CF_CLI_BIN" cloudflare status --json) || die "local status after logout"
if jq -e '.state == "signed_out"' <<<"$st_local" >/dev/null; then
  pass "local session is signed out"
else
  fail "expected signed_out after logout" "$st_local"
fi

curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before post-logout ops"
out=$(adm deploy "$app" --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v2 after local OAuth logout succeeds" 0 "$code" "$out"
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1); code=$?
expect_code "ingress apply after local OAuth logout succeeds" 0 "$code" "$out"
ing_post=$(adm ingress status --json) || die "ingress status after logout"
if jq -e '.configured == true and .tunnel != null and (.connector | length > 0) and (.connector[0].running >= 1)' <<<"$ing_post" >/dev/null; then
  pass "connector and managed ingress continue working after local OAuth logout"
else
  fail "post-logout ingress status" "$ing_post"
fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after post-logout ops"
if jq -e '[.[] | select(.Operation == "authorize" or .Operation == "exchange" or .Operation == "refresh" or .Operation == "revoke")] | length == 0' <<<"$calls" >/dev/null; then
  pass "ordinary agent made zero OAuth requests during post-logout deploy and ingress apply"
else
  fail "agent made unexpected OAuth requests" "$calls"
fi

finish
