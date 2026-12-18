#!/bin/bash
# 140-cloudflare-access-credentials exercises PR D (part 1):
# - Step 1: connect a public DNS-managed environment using the standard OAuth profile.
# - Step 2: add protected image and Compose hostnames in an overlay and preview
#   precisely the two account-wide Access permission additions + additional consent.
# - Step 4: authorize access.write and access-acct.write (never zone-access.write)
#   through the fake, replace the credential, inspect its exact policy, verify the
#   old token ID is retired only after agent checks, and confirm repeat connect is no-op.
# - Step 5: connect a DNS-disabled protected environment and confirm both account
#   Access permissions are granted with zero zone grants.
# - Step 6: refuse identity-provider reads, app reads, and the first real Access
#   writes separately, verifying distinct fixed errors, preserved service availability,
#   and no silent fallback to public routes.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

nonce=$(openssl rand -hex 6) || exit 1
acct_id="acct-acc-$nonce"
client_id="000000000000000000000000000000a1"
dns_proj="$PROJECT-d1dns-$nonce"
dns_env="prod"
nodns_proj="$PROJECT-d1nodns-$nonce"
nodns_env="prod"
inv_proj="$PROJECT-d1inv-$nonce"
inv_env="prod"
inv2_proj="$PROJECT-d1inv2-$nonce"
inv2_env="prod"
repo="$REG/$PROJECT-$ENVN-cfacc-$nonce/cloudflared"
tag="$repo:fake"
pub_host="pub-$nonce.example.com"
priv_host="priv-$nonce.example.com"
admin_host="admin-$nonce.example.com"
nodns_host="nodns-$nonce.example.com"
inv_host="inv-$nonce.example.com"
inv2_host="inv2-$nonce.example.com"

work=$(mktemp -d "$RUN/cf-acc.XXXXXX") || exit 1
dns_dir="$work/dns-checkout"
nodns_dir="$work/nodns-checkout"
inv_dir="$work/inv-checkout"
inv2_dir="$work/inv2-checkout"
mkdir -p "$dns_dir/.kedgr" "$nodns_dir/.kedgr" "$inv_dir/.kedgr" "$inv2_dir/.kedgr" "$work/browser-bin" || exit 1
manual_file="$work/manual-token"
cf_pid="$work/fakecloudflare-140.pid"
cf_log="$LOG/fakecloudflare-140.log"
cfg="$work/cli-config.json"

fake_started=""
agent_changed=""
dns_deployed=""
image_imported=""

die() { fail "$1" "${2:-}"; finish; }

cleanup() {
  local code=$? image
  if [ -n "$fake_started" ]; then
    curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null 2>&1 || :
    curl_local -fsS -X DELETE "http://$addr/_fake/faults" >/dev/null 2>&1 || :
  fi
  if [ -n "$dns_deployed" ]; then
    "$BIN" destroy --project "$dns_proj" -e "$dns_env" --config "$cfg" --confirm "$dns_proj/$dns_env" --tunnel >/dev/null 2>&1 || :
  fi
  d network rm "$dns_proj-$dns_env" "$nodns_proj-$nodns_env" "$inv_proj-$inv_env" >/dev/null 2>&1 || :
  if [ -n "$agent_changed" ]; then
    stop_agent >/dev/null 2>&1 || :
    cp "$work/agent.before" "$RUN/agent.json" || echo "could not restore agent configuration" >&2
    if [ "$code" -eq 0 ]; then start_agent >/dev/null 2>&1 || echo "could not restart restored agent" >&2; fi
  fi
  if [ -n "$fake_started" ]; then
    stop_proc "$cf_pid" "$CF_BIN" || :
  fi
  if [ -n "$image_imported" ]; then
    for image in "$tag" "${pinned:-}"; do
      [ -n "$image" ] && d rmi "$image" >/dev/null 2>&1 || :
    done
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT

# Prepare pinned fakecloudflared image so real ingress apply runs cleanly.
mkdir -p "$work/stage/usr/local/bin" || die "create connector staging dir"
install -m 755 "$CFD_BIN" "$work/stage/usr/local/bin/cloudflared" || die "stage fakecloudflared"
tar -C "$work/stage" -cf "$work/connector.tar" usr/local/bin/cloudflared || die "pack connector tar"
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.cfacc=$FIXTURE_ID.$nonce" "$work/connector.tar" "$tag" >/dev/null || die "import fakecloudflared image"
image_imported=1
d push "$tag" >/dev/null || die "push fakecloudflared image"
pinned=$(d image inspect "$tag" | jq -er --arg prefix "$repo@sha256:" '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die "read fakecloudflared digest"
[ -n "$pinned" ] || die "empty fakecloudflared digest"
web_repo="$REG/e2e/web"
web_img="$REG/e2e/web@$WEB_V1_DIGEST"

# Start fakecloudflare with OAuth and Access endpoints.
(umask 077; openssl rand -hex 32 >"$manual_file") || die "create fake manual token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$acct_id" -token-file "$manual_file" -zones example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "fakecloudflare ready" grep -Eq "$serving" "$cf_log" || die "start fakecloudflare"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | head -n 1)
[ -n "$addr" ] || die "read fakecloudflare address"

cloudflare_oauth_runtime "http://$addr" files || die "configure OAuth runtime"
export KEDGR_CLOUDFLARE_API_URL="http://$addr/client/v4"
export HOME="$work/home"
mkdir -p "$HOME" || die "create isolated HOME"

# Add three isolated environments to the running agent.
agent_url=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url' "$RUN/admin.json") || die "read agent URL"
printf '{"projects":{}}\n' >"$cfg" || die "init cli config"
cp "$RUN/agent.json" "$work/agent.before" || die "backup agent.json"
stop_agent || die "stop agent before adding isolated environments"
agent_changed=1

add_isolated_env() {
  local proj=$1 envn=$2 var=$3 generated token entry
  generated=$("$BIN" agent token --project "$proj" -e "$envn" --name admin --scope admin) || return 1
  token=$(sed -n 's/^token: //p' <<<"$generated")
  entry=$(sed -n '3p' <<<"$generated")
  [[ $token == bty.* && $entry == \{* ]] || return 1
  export "$var=$token"
  mkdir -p "$work/state-$proj-$envn" || return 1
  openssl rand 32 >"$work/key-$proj-$envn" || return 1
  jq --arg p "$proj" --arg e "$envn" --arg d "$work/state-$proj-$envn" --arg k "$work/key-$proj-$envn" \
    --argjson t "$entry" --arg url "http://$addr/client/v4" '
    .cloudflare_api_url = $url
    | .environments += [{project:$p, environment:$e, state_dir:$d, key_file:$k, tokens:[$t], protected:false}]
  ' "$RUN/agent.json" >"$work/agent.next" || return 1
  cp "$work/agent.next" "$RUN/agent.json" || return 1
  jq --arg p "$proj" --arg e "$envn" --arg u "$agent_url" --arg v "$var" \
    '.projects[$p].environments[$e] = {url:$u, token_env:$v}' "$cfg" >"$work/cfg.next" || return 1
  cp "$work/cfg.next" "$cfg" || return 1
}

add_isolated_env "$dns_proj" "$dns_env" "KEDGR_CF140_DNS_TOKEN" || die "add dns env"
add_isolated_env "$nodns_proj" "$nodns_env" "KEDGR_CF140_NODNS_TOKEN" || die "add nodns env"
add_isolated_env "$inv_proj" "$inv_env" "KEDGR_CF140_INV_TOKEN" || die "add inv env"
add_isolated_env "$inv2_proj" "$inv2_env" "KEDGR_CF140_INV2_TOKEN" || die "add inv2 env"
create_environment_network "$dns_proj-$dns_env" || die "create dns environment network"
start_agent >/dev/null || die "start agent with isolated environments"

# Fake browser helper completes redirects in memory and records scope requests (never secrets/codes).
printf '{"origin":"http://%s","account":"%s","client_id":"%s"}\n' "$addr" "$acct_id" "$client_id" >"$work/browser-config.json" || die "write browser config"
cat >"$work/browser.py" <<'PY'
import json, pathlib, sys, urllib.error, urllib.request
from urllib.parse import parse_qs, urlsplit

root = pathlib.Path(__file__).parent
cfg = json.loads((root / "browser-config.json").read_text())
origin, account, client_id = cfg["origin"], cfg["account"], cfg["client_id"]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(NoRedirect)
def location(url):
    try:
        with opener.open(url, timeout=30) as response:
            return response.headers["Location"]
    except urllib.error.HTTPError as response:
        return response.headers["Location"]

try:
    start = sys.argv[1]
    auth_url = location(start)
    q = parse_qs(urlsplit(auth_url).query)
    scopes = q.get("scope", [""])[0].split()
    callback = q.get("redirect_uri", [""])[0]
    body = {
        "client_id": client_id,
        "grant_id": "grant-140",
        "redirect_uri": callback,
        "scopes": scopes,
        "accounts": [account],
        "account_fixtures": [{"id": account, "name": "Access E2E Account"}],
    }
    req = urllib.request.Request(origin + "/_fake/oauth", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()
    cb_url = location(auth_url)
    with urllib.request.urlopen(cb_url, timeout=30) as resp:
        resp.read()
    with (root / "browser.events").open("a") as events:
        events.write("authorized\n")
    with (root / "browser.scopes").open("a") as scope_log:
        scope_log.write(" ".join(scopes) + "\n")
except Exception as exc:
    sys.stderr.write(f"fake browser failed: {exc}\n")
    sys.exit(1)
PY
printf '#!/bin/sh\nexec /usr/bin/python3 "%s/browser.py" "$1"\n' "$work" >"$work/browser-bin/xdg-open" || die "write fake xdg-open"
chmod 700 "$work/browser-bin/xdg-open" || die "chmod fake xdg-open"

# Sign in with the standard DNS OAuth profile (NO Access scopes).
login_err="$work/login.err"
login_out="$work/login.out"
"$CF_CLI_BIN" cloudflare login --permissions dns --no-browser >"$login_out" 2>"$login_err" &
login_pid=$!
wait_for "standard login link printed" grep -Eq '^http://127\.0\.0\.1:[0-9]+/oauth/start' "$login_err" || die "wait for standard login link" "$(cat "$login_err")"
start_url=$(grep -Eo '^http://127\.0\.0\.1:[0-9]+/oauth/start[^ ]*' "$login_err" | head -n 1)
/usr/bin/python3 "$work/browser.py" "$start_url" || die "complete standard OAuth login"
wait "$login_pid" || die "standard cloudflare login failed" "$(cat "$login_err")"
rm -f "$work/browser.events" "$work/browser.scopes"
pass "signed in with standard DNS OAuth profile (no Access scopes)"

# ---------------------------------------------------------------------------
# Step 1: Connect public DNS-managed environment using the standard OAuth profile.
# ---------------------------------------------------------------------------
cat >"$dns_dir/.kedgr/kedgr.yml" <<YML
project: $dns_proj
network: $dns_proj-$dns_env
ingress:
  cloudflare:
    account_id: $acct_id
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $dns_proj-$dns_env
    image: $pinned
apps:
  web:
    kind: image
    image: $web_repo
    roles:
      main:
        port: 80
        hostnames: [$pub_host]
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML

"$CF_CLI_BIN" context link --manifest-dir "$dns_dir/.kedgr" --config "$cfg" >/dev/null || die "link dns project"
step1_out=$("$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --confirm "$dns_proj/$dns_env" --json 2>"$work/step1.err") || die "step 1 public connect failed" "$(cat "$work/step1.err")"
jq -e '.outcome_state=="connected" and .credential_installed==true and .credential_confirmed==true' <<<"$step1_out" >/dev/null || die "step 1 unexpected outcome" "$step1_out"
[ ! -e "$work/browser.events" ] || die "step 1 public connect unexpectedly reauthorized"

st1=$("$CF_CLI_BIN" cloudflare status --context "$dns_proj/$dns_env" --config "$cfg" --json) || die "read step 1 status"
token1_id=$(jq -er '.current.id' <<<"$st1") || die "read step 1 token ID"
jq -e --arg acct "com.cloudflare.api.account.$acct_id" '
  .mode=="managed"
  and ([.current.policy.policies[] | select(.resource==$acct) | .group_ids[]] | length) == 1
  and ([.current.policy.policies[] | select(.resource|startswith("com.cloudflare.api.account.zone."))] | length) == 1
' <<<"$st1" >/dev/null || die "step 1 policy should have Tunnel + exact zone only (no Access)" "$st1"
pass "step 1: public DNS environment connected with standard profile and no Access scopes"

# Deploy web and apply public ingress so live service availability is established before step 2/6.
out=$("$BIN" deploy web --version v1 --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || die "deploy web in step 1" "$out"
dns_deployed=1
out=$("$BIN" ingress apply --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || die "apply public ingress in step 1" "$out"
pass "step 1: public web service and ingress applied"

# ---------------------------------------------------------------------------
# Step 2: Add protected image and Compose hostnames in overlay; preview upgrade.
# ---------------------------------------------------------------------------
cat >"$dns_dir/.kedgr/admin.compose.yml" <<YML
services:
  web:
    image: $web_img
    networks: [env]
networks:
  env:
    external: true
    name: \${KEDGR_NETWORK}
YML
cat >"$dns_dir/.kedgr/kedgr.$dns_env.yml" <<YML
ingress:
  cloudflare:
    access:
      login: [onetimepin]
      policies:
        team:
          emails: [ops@example.com]
apps:
  web:
    roles:
      main:
        hostnames: [$pub_host, $priv_host]
        access: team
  admin:
    kind: compose
    file: admin.compose.yml
    deploy: {verify: false}
    hostnames:
      - hostname: $admin_host
        service: web
        port: 80
        access: team
YML

before_calls=$(curl_local -fsS "http://$addr/_fake/calls" | jq 'length') || die "read fake calls before step 2"
step2_text=$("$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --dry-run 2>"$work/step2.err") || die "step 2 text preview failed" "$(cat "$work/step2.err")"
for want in \
  "Cloudflare credentials need updating." \
  "Add account-wide permissions" \
  "+ Access Apps and Policies Edit" \
  "+ Access Organizations, Identity Providers, and Groups Edit" \
  "Additional Cloudflare consent is required."; do
  grep -Fq "$want" <<<"$step2_text" || die "step 2 text preview missing $want" "$step2_text"
done
step2_json=$("$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --dry-run --json 2>"$work/step2j.err") || die "step 2 JSON preview failed" "$(cat "$work/step2j.err")"
jq -e '
  .planned_action=="replace"
  and .additional_consent==true
  and .cloudflare_access==true
  and (.missing_scopes | index("access.write") != null)
  and (.missing_scopes | index("access-acct.write") != null)
  and (.missing_scopes | index("zone-access.write") == null)
' <<<"$step2_json" >/dev/null || die "step 2 JSON preview unexpected" "$step2_json"
[ ! -e "$work/browser.events" ] || die "step 2 preview opened browser"
after_preview_creates=$(curl_local -fsS "http://$addr/_fake/calls" | jq --argjson n "$before_calls" '[.[$n:][] | select(.Operation=="tokens_create")] | length') || die "count preview creates"
[ "$after_preview_creates" -eq 0 ] || die "step 2 preview created tokens"
pass "step 2: protected image + Compose overlay previews precisely the two account-wide Access additions"

# ---------------------------------------------------------------------------
# Step 4: Noninteractive consent refusal, interactive incremental consent, policy & agent-checked retirement.
# ---------------------------------------------------------------------------
curl_local -fsS -X DELETE "http://$addr/_fake/calls" >/dev/null || die "clear calls before step 4"

# 4a. Noninteractive --json and CI=true must never open a browser or create tokens.
code=0
ni_json=$(CI= PATH="$work/browser-bin:$PATH" "$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --confirm "$dns_proj/$dns_env" --json 2>"$work/step4-ni-json.err") || code=$?
[ "$code" -eq 1 ] || die "step 4 noninteractive --json should exit 1, got $code" "$ni_json"
jq -e '.outcome_state=="refused" and .credential_installed==false' <<<"$ni_json" >/dev/null || die "step 4 noninteractive --json unexpected outcome" "$ni_json"
for want in "access.write" "access-acct.write" "kedgr cloudflare connect --context $dns_proj/$dns_env" "interactive terminal"; do
  grep -Fq "$want" "$work/step4-ni-json.err" || die "step 4 noninteractive --json stderr missing $want" "$(cat "$work/step4-ni-json.err")"
done
if grep -Fq "kedgr cloudflare login" "$work/step4-ni-json.err"; then die "step 4 noninteractive --json stderr must not recommend standalone cloudflare login" "$(cat "$work/step4-ni-json.err")"; fi
code=0
CI=true PATH="$work/browser-bin:$PATH" "$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --confirm "$dns_proj/$dns_env" >"$work/step4-ni-ci.out" 2>"$work/step4-ni-ci.err" || code=$?
[ "$code" -eq 1 ] || die "step 4 CI=true should exit 1, got $code" "$(cat "$work/step4-ni-ci.err")"
[ ! -e "$work/browser.events" ] || die "step 4 noninteractive/CI connect opened browser"
ni_creates=$(curl_local -fsS "http://$addr/_fake/calls" | jq '[.[] | select(.Operation=="tokens_create")] | length') || die "count noninteractive creates"
[ "$ni_creates" -eq 0 ] || die "step 4 noninteractive/CI connect created tokens"
pass "step 4a: noninteractive --json and CI=true refuse missing Access scopes without opening a browser"

# 4b. Drive interactive incremental consent through the terminal driver with CI cleared.
curl_local -fsS -X DELETE "http://$addr/_fake/calls" >/dev/null || die "clear calls before step 4b"
cat >"$work/step4-upgrade.json" <<'JSON'
[{"wait_text":"Update the managed credential?","timeout":"60s"},{"snapshot":"preview"},
 {"type":"y"},{"keys":["enter"]},{"wait_text":"Cloudflare connected.","timeout":"60s"},
 {"expect_exit":0},{"snapshot":"complete"}]
JSON
CI= "$TUI_BIN" --command "$CF_CLI_BIN cloudflare connect --context $dns_proj/$dns_env --config $cfg" \
  --size 180x65 --script "$work/step4-upgrade.json" --out "$LOG/tui-cf140-upgrade" --timeout 120s \
  --env "PATH=$work/browser-bin:$PATH" --redact-env KEDGR_CF140_DNS_TOKEN >"$work/step4-driver.log" 2>&1 || die "step 4 interactive upgrade failed" "$(cat "$work/step4-driver.log")"

browser_count=$(wc -l <"$work/browser.events") || die "count browser events"
[ "$browser_count" -eq 1 ] || die "expected 1 incremental browser authorization, got $browser_count"
grep -Fq "access.write" "$work/browser.scopes" || die "incremental consent missing access.write"
grep -Fq "access-acct.write" "$work/browser.scopes" || die "incremental consent missing access-acct.write"
if grep -Fq "zone-access.write" "$work/browser.scopes"; then die "incremental consent requested forbidden zone-access.write"; fi

st4=$("$CF_CLI_BIN" cloudflare status --context "$dns_proj/$dns_env" --config "$cfg" --json) || die "read step 4 status"
token2_id=$(jq -er '.current.id' <<<"$st4") || die "read step 4 token ID"
[ "$token2_id" != "$token1_id" ] || die "step 4 did not replace token ID"
jq -e --arg acct "com.cloudflare.api.account.$acct_id" '
  .mode=="managed"
  and .previous==null
  and .current.access_permissions==true
  and ([.current.policy.policies[] | select(.resource==$acct) | .group_ids[]] | sort) == [
    "10000000000000000000000000000001",
    "10000000000000000000000000000004",
    "10000000000000000000000000000006"
  ]
  and ([.checks[] | select(.kind=="access_organizations" and .state=="ok")] | length) == 1
  and ([.checks[] | select(.kind=="access_apps" and .state=="ok")] | length) == 1
' <<<"$st4" >/dev/null || die "step 4 token policy or checks unexpected" "$st4"

# Confirm old token was deleted ONLY AFTER agent-side persisted credential verification and
# Access checks succeeded (1=CLI check, 2=agent pre-install check, 3=agent persisted readback,
# 4+=agent pre-retirement status checks, all strictly between tokens_create and tokens_delete).
step4_calls=$(curl_local -fsS "http://$addr/_fake/calls") || die "read step 4 calls"
jq -e --arg old "$token1_id" --arg new "$token2_id" '
  (map(.Operation=="tokens_create" and .Status==200) | index(true)) as $create
  | (map(.Operation=="tokens_delete" and .TokenID==$old and .Status==200) | index(true)) as $del
  | ($create != null and $del != null and $create < $del)
  and (.[$create:$del] | [ .[] | select(.Operation=="tokens_verify" and .TokenID==$new and .Status==200) ] | length) >= 4
  and (.[$create:$del] | [ .[] | select(.Operation=="access_organizations" and .Status==200) ] | length) >= 4
  and (.[$create:$del] | [ .[] | select(.Operation=="access_apps" and .Status==200) ] | length) >= 4
' <<<"$step4_calls" >/dev/null || die "old token was deleted before agent persisted verification and Access checks completed" "$step4_calls"

# Repeat equivalent connect must be a no-op with zero reauthorization.
repeat_out=$(CI= PATH="$work/browser-bin:$PATH" "$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --confirm "$dns_proj/$dns_env" --json 2>"$work/repeat.err") || die "repeat connect failed" "$(cat "$work/repeat.err")"
jq -e '.outcome_state=="noop"' <<<"$repeat_out" >/dev/null || die "repeat connect was not noop" "$repeat_out"
browser_count2=$(wc -l <"$work/browser.events") || die "recount browser events"
[ "$browser_count2" -eq 1 ] || die "repeat connect reauthorized ($browser_count2 opens)"
pass "step 4: interactive incremental consent replaced token with exact Access policy, retired old ID only after agent readback checks, and repeat was no-op"

# ---------------------------------------------------------------------------
# Step 5: DNS-disabled protected environment (both Access rights, zero zone grants).
# ---------------------------------------------------------------------------
cat >"$nodns_dir/.kedgr/kedgr.yml" <<YML
project: $nodns_proj
network: $nodns_proj-$nodns_env
ingress:
  cloudflare:
    account_id: $acct_id
    api_token_secret: CF_TOKEN
    dns: false
    tunnel: $nodns_proj-$nodns_env
    image: $pinned
    access:
      login: [onetimepin]
      policies:
        team:
          emails: [ops@example.com]
apps:
  web:
    kind: image
    image: $web_repo
    roles:
      main:
        port: 80
        hostnames: [$nodns_host]
        access: team
YML
"$CF_CLI_BIN" context link --manifest-dir "$nodns_dir/.kedgr" --config "$cfg" >/dev/null || die "link nodns project"
step5_out=$(CI= PATH="$work/browser-bin:$PATH" "$CF_CLI_BIN" cloudflare connect --context "$nodns_proj/$nodns_env" --config "$cfg" --confirm "$nodns_proj/$nodns_env" --json 2>"$work/step5.err") || die "step 5 DNS-off connect failed" "$(cat "$work/step5.err")"
jq -e '.outcome_state=="connected" and .credential_confirmed==true' <<<"$step5_out" >/dev/null || die "step 5 unexpected outcome" "$step5_out"
st5=$("$CF_CLI_BIN" cloudflare status --context "$nodns_proj/$nodns_env" --config "$cfg" --json) || die "read step 5 status"
jq -e --arg acct "com.cloudflare.api.account.$acct_id" '
  .mode=="managed"
  and ((.current.zone_ids // []) | length) == 0
  and (.current.policy.policies | length) == 1
  and .current.policy.policies[0].resource == $acct
  and (.current.policy.policies[0].group_ids | sort) == [
    "10000000000000000000000000000001",
    "10000000000000000000000000000004",
    "10000000000000000000000000000006"
  ]
  and ([.checks[] | select(.kind=="zone")] | length) == 0
  and ([.checks[] | select(.kind=="access_organizations" and .state=="ok")] | length) == 1
  and ([.checks[] | select(.kind=="access_apps" and .state=="ok")] | length) == 1
' <<<"$st5" >/dev/null || die "step 5 DNS-off protected policy should have both Access rights and zero zone grants" "$st5"
browser_count3=$(wc -l <"$work/browser.events") || die "recount browser events after step 5"
[ "$browser_count3" -eq 1 ] || die "step 5 unexpectedly reauthorized ($browser_count3 opens)"
pass "step 5: DNS-disabled protected environment has both account Access rights and zero zone grants"

# ---------------------------------------------------------------------------
# Step 6: Refuse identity-provider reads, app reads, and first real Access writes separately.
# ---------------------------------------------------------------------------
cat >"$inv_dir/.kedgr/kedgr.yml" <<YML
project: $inv_proj
network: $inv_proj-$inv_env
ingress:
  cloudflare:
    account_id: $acct_id
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $inv_proj-$inv_env
    image: $pinned
    access:
      login: [onetimepin]
      policies:
        team:
          emails: [ops@example.com]
apps:
  web:
    kind: image
    image: $web_repo
    roles:
      main:
        port: 80
        hostnames: [$inv_host]
        access: team
YML
"$CF_CLI_BIN" context link --manifest-dir "$inv_dir/.kedgr" --config "$cfg" >/dev/null || die "link inv project"
"$BIN" secret set CF_TOKEN --project "$inv_proj" -e "$inv_env" --config "$cfg" <"$manual_file" >/dev/null || die "seed manual secret for step 6"

# 6a. Refused identity-provider reads stop migration and keep manual secret intact.
curl_local -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "$(jq -nc --arg a "$acct_id" '{operation:"access_identity_providers",account_id:$a,phase:"before",mode:"status",status:403}')" \
  "http://$addr/_fake/faults" >/dev/null || die "inject idp read 403"
code=0
out6a=$("$CF_CLI_BIN" cloudflare connect --context "$inv_proj/$inv_env" --config "$cfg" --confirm "$inv_proj/$inv_env" --json 2>"$work/step6a.err") || code=$?
[ "$code" -eq 1 ] || die "6a refused idp read should exit 1, got $code" "$out6a"
jq -e '.outcome_state=="verification_failed" and .credential_installed==false' <<<"$out6a" >/dev/null || die "6a unexpected JSON" "$out6a"
grep -Fq "organization or identity provider" "$work/step6a.err" || die "6a missing distinct idp read refusal" "$(cat "$work/step6a.err")"
st6a=$("$CF_CLI_BIN" cloudflare status --context "$inv_proj/$inv_env" --config "$cfg" --json) || die "read 6a status"
jq -e '.mode!="managed"' <<<"$st6a" >/dev/null || die "6a installed managed credential" "$st6a"
sec6a=$("$BIN" secret list --project "$inv_proj" -e "$inv_env" --config "$cfg" --json) || die "list 6a secrets"
jq -e 'any(.[]; .name=="CF_TOKEN")' <<<"$sec6a" >/dev/null || die "6a removed manual secret" "$sec6a"
curl_local -fsS -X DELETE "http://$addr/_fake/faults" >/dev/null || die "clear 6a fault"
pass "step 6a: refused identity-provider reads stop migration with distinct fixed error and keep manual secret"

# 6b. Refused Access app reads stop migration with its own distinct error.
cat >"$inv2_dir/.kedgr/kedgr.yml" <<YML
project: $inv2_proj
network: $inv2_proj-$inv2_env
ingress:
  cloudflare:
    account_id: $acct_id
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $inv2_proj-$inv2_env
    image: $pinned
    access:
      login: [onetimepin]
      policies:
        team:
          emails: [ops@example.com]
apps:
  web:
    kind: image
    image: $web_repo
    roles:
      main:
        port: 80
        hostnames: [$inv2_host]
        access: team
YML
"$CF_CLI_BIN" context link --manifest-dir "$inv2_dir/.kedgr" --config "$cfg" >/dev/null || die "link inv2 project"
"$BIN" secret set CF_TOKEN --project "$inv2_proj" -e "$inv2_env" --config "$cfg" <"$manual_file" >/dev/null || die "seed manual secret for step 6b"

curl_local -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "$(jq -nc --arg a "$acct_id" '{operation:"access_apps",account_id:$a,phase:"before",mode:"status",status:403}')" \
  "http://$addr/_fake/faults" >/dev/null || die "inject apps read 403"
code=0
out6b=$("$CF_CLI_BIN" cloudflare connect --context "$inv2_proj/$inv2_env" --config "$cfg" --confirm "$inv2_proj/$inv2_env" --json 2>"$work/step6b.err") || code=$?
[ "$code" -eq 1 ] || die "6b refused apps read should exit 1, got $code" "$out6b"
jq -e '.outcome_state=="verification_failed" and .credential_installed==false' <<<"$out6b" >/dev/null || die "6b unexpected JSON" "$out6b"
grep -Fq "policy or application" "$work/step6b.err" || die "6b missing distinct apps read refusal" "$(cat "$work/step6b.err")"
st6b=$("$CF_CLI_BIN" cloudflare status --context "$inv2_proj/$inv2_env" --config "$cfg" --json) || die "read 6b status"
jq -e '.mode!="managed"' <<<"$st6b" >/dev/null || die "6b installed managed credential" "$st6b"
sec6b=$("$BIN" secret list --project "$inv2_proj" -e "$inv2_env" --config "$cfg" --json) || die "list 6b secrets"
jq -e 'any(.[]; .name=="CF_TOKEN")' <<<"$sec6b" >/dev/null || die "6b removed manual secret" "$sec6b"
curl_local -fsS -X DELETE "http://$addr/_fake/faults" >/dev/null || die "clear 6b fault"
pass "step 6b: refused Access app reads stop migration with distinct fixed error and keep manual secret"

# 6c. Refused first real Access write (POST /access/policies 403) fails safely with no public fallback and preserves existing web service.
curl_local -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "$(jq -nc --arg p "/accounts/$acct_id/access/policies" '{method:"POST",prefix:$p,status:403}')" \
  "http://$addr/_fake/fail" >/dev/null || die "inject Access policy POST 403"
code=0
out6c=$("$BIN" deploy web --version v1 --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || code=$?
[ "$code" -ne 0 ] || die "6c refused first Access write must fail protected deploy" "$out6c"
grep -Fq "Cloudflare Access needs Apps and Policies Edit permission" <<<"$out6c" || die "6c missing fixed Access write refusal" "$out6c"

# Confirm no unprotected/public route or DNS record was created for priv_host or admin_host, and existing pub_host remains intact.
state6c=$(curl_local -fsS "http://$addr/_fake/state") || die "read fake state after 6c"
jq -e --arg priv "$priv_host" --arg adm "$admin_host" --arg pub "$pub_host" '
  ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$priv or .hostname==$adm)] | length) == 0
  and ([.records["example.com"][]? | select(.name==$priv or .name==$adm)] | length) == 0
  and ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$pub)] | length) == 1
' <<<"$state6c" >/dev/null || die "6c leaked unprotected route/DNS or broke existing public route" "$state6c"

# Clear write fault and confirm real protected publication succeeds for both image and Compose apps.
curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || die "clear 6c fault"
out=$("$BIN" deploy web --version v1 --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || die "deploy protected web after clearing fault failed" "$out"
out=$("$BIN" deploy admin --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || die "deploy protected admin after clearing fault failed" "$out"
state_ok=$(curl_local -fsS "http://$addr/_fake/state") || die "read fake state after protected apply"
jq -e --arg priv "$priv_host" --arg adm "$admin_host" '
  ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$priv and .originRequest.access.required==true)] | length) == 1
  and ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$adm and .originRequest.access.required==true)] | length) == 1
  and ([.access_apps[]? | select(.destinations[0].uri==$priv or .destinations[0].uri==$adm)] | length) == 2
' <<<"$state_ok" >/dev/null || die "protected deploy did not create guarded rules and Access apps" "$state_ok"
pass "step 6c: refused first Access write failed safely without public fallback, preserved service, and recovery applied protected routes"

finish
