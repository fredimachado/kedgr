#!/bin/bash
# 140-cloudflare-access-credentials exercises PR D (parts 1 & 2, plan steps 1–9):
# - Step 1: connect a public DNS-managed environment using the standard OAuth profile.
# - Step 2: add protected image and Compose hostnames in an overlay and preview
#   precisely the two account-wide Access permission additions + additional consent.
# - Step 3: decline consent, attempt protected publication, verify safe refusal
#   and zero public routes or unprotected DNS records.
# - Step 4: verify noninteractive refusal, authorize access.write and access-acct.write
#   interactively via PTY, replace credential, verify agent readback before retirement.
# - Step 5: connect a DNS-disabled protected environment (both Access rights, zero zones).
# - Step 6: refuse identity-provider reads, app reads, and first real Access writes
#   separately, verifying distinct fixed errors, preserved service, and no public fallback.
# - Step 7: start deliberate Access removal, interrupt cleanup mid-way, verify permission
#   reduction and disconnect remain blocked while Access state is outstanding.
# - Step 8: finish cleanup, preview reduction, replace to smaller policy, confirm external
#   Access resources and unrelated DNS records remain unchanged.
# - Step 9: log out locally, then run protected deployment and faulted recovery using
#   the agent's child credential alone with zero OAuth calls.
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
auth_file="$work/manual-auth.hdr"
cf_pid="$work/fakecloudflare-140.pid"
cf_log="$LOG/fakecloudflare-140.log"
cfg="$work/cli-config.json"

fake_started=""
agent_changed=""
dns_deployed=""
nodns_deployed=""
image_imported=""

die() { fail "$1" "${2:-}"; finish; }

manual_api() {
  curl_local -fsS -X "$1" -H "@$auth_file" -H 'Content-Type: application/json' \
    --data-binary "${3:-}" "http://$addr/client/v4/$2"
}

cleanup() {
  local code=$? image
  if [ -n "$fake_started" ]; then
    curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null 2>&1 || :
    curl_local -fsS -X DELETE "http://$addr/_fake/faults" >/dev/null 2>&1 || :
  fi
  if [ -n "$nodns_deployed" ]; then
    "$BIN" destroy --project "$nodns_proj" -e "$nodns_env" --config "$cfg" --confirm "$nodns_proj/$nodns_env" --tunnel >/dev/null 2>&1 || :
  fi
  if [ -n "$dns_deployed" ]; then
    "$BIN" destroy --project "$dns_proj" -e "$dns_env" --config "$cfg" --confirm "$dns_proj/$dns_env" --tunnel >/dev/null 2>&1 || :
  fi
  d network rm "$dns_proj-$dns_env" "$nodns_proj-$nodns_env" >/dev/null 2>&1 || :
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
(umask 077; openssl rand -hex 32 >"$manual_file"; printf 'Authorization: Bearer %s\n' "$(cat "$manual_file")" >"$auth_file") || die "create fake manual token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$acct_id" -token-file "$manual_file" -zones example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "fakecloudflare ready" grep -Eq "$serving" "$cf_log" || die "start fakecloudflare"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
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
create_environment_network "$nodns_proj-$nodns_env" || die "create nodns environment network"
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
start_url=$(grep -Eo '^http://127\.0\.0\.1:[0-9]+/oauth/start[^ ]*' "$login_err" | sed -n '1p')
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
  "+ Access Apps and Policies Write" \
  "+ Access Organizations, Identity Providers, and Groups Write" \
  "Additional Cloudflare consent is required." \
  "resolved after authorization"; do
  grep -Fq "$want" <<<"$step2_text" || die "step 2 text preview missing $want" "$step2_text"
done
step2_json=$("$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --dry-run --json 2>"$work/step2j.err") || die "step 2 JSON preview failed" "$(cat "$work/step2j.err")"
jq -e '
  .planned_action=="replace"
  and .incomplete==true
  and .credential_policy==null
  and .additional_consent==true
  and .cloudflare_access==true
  and (.missing_scopes | index("access.write") != null)
  and (.missing_scopes | index("access-acct.write") != null)
  and (.missing_scopes | index("zone-access.write") == null)
' <<<"$step2_json" >/dev/null || die "step 2 JSON preview unexpected" "$step2_json"
[ ! -e "$work/browser.events" ] || die "step 2 preview opened browser"
after_preview_calls=$(curl_local -fsS "http://$addr/_fake/calls" | jq --argjson n "$before_calls" '[.[$n:][] | select(.Operation=="tokens_create" or .Operation=="permission_groups")] | length') || die "count preview calls"
[ "$after_preview_calls" -eq 0 ] || die "step 2 preview called permission_groups or created tokens"
pass "step 2: protected image + Compose overlay previews precisely the two account-wide Access additions"

# 2b. Fresh Access environment (no token yet) on a standard DNS-only session must also
# produce an incomplete dry-run preview without failing on the filtered permission catalog.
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
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
"$CF_CLI_BIN" context link --manifest-dir "$nodns_dir/.kedgr" --config "$cfg" >/dev/null || die "link nodns project"
before_fresh_calls=$(curl_local -fsS "http://$addr/_fake/calls" | jq 'length') || die "read fake calls before step 2b"
step2b_text=$("$CF_CLI_BIN" cloudflare connect --context "$nodns_proj/$nodns_env" --config "$cfg" --dry-run 2>"$work/step2b.err") || die "step 2b fresh Access text preview failed" "$(cat "$work/step2b.err")"
for want in \
  "Access Apps and Policies Write" \
  "Access Organizations, Identity Providers, and Groups Write" \
  "Cloudflare Tunnel Write" \
  "access.write" \
  "access-acct.write" \
  "resolved after authorization"; do
  grep -Fq "$want" <<<"$step2b_text" || die "step 2b fresh Access preview missing $want" "$step2b_text"
done
step2b_json=$("$CF_CLI_BIN" cloudflare connect --context "$nodns_proj/$nodns_env" --config "$cfg" --dry-run --json 2>"$work/step2bj.err") || die "step 2b fresh Access JSON preview failed" "$(cat "$work/step2bj.err")"
jq -e '
  .planned_action=="create"
  and .incomplete==true
  and .credential_policy==null
  and .additional_consent==true
  and .cloudflare_access==true
  and (.missing_scopes | index("access.write") != null)
  and (.missing_scopes | index("access-acct.write") != null)
' <<<"$step2b_json" >/dev/null || die "step 2b fresh Access JSON preview unexpected" "$step2b_json"
after_fresh_calls=$(curl_local -fsS "http://$addr/_fake/calls" | jq --argjson n "$before_fresh_calls" '[.[$n:][] | select(.Operation=="tokens_create" or .Operation=="permission_groups")] | length') || die "count step 2b calls"
[ "$after_fresh_calls" -eq 0 ] || die "step 2b fresh Access preview called permission_groups or created tokens"
pass "step 2b: fresh Access environment dry-run reports incomplete plan on DNS-only session without policy error"

# ---------------------------------------------------------------------------
# Step 3: Decline consent; attempt protected publication; verify safe refusal and no public fallback.
# ---------------------------------------------------------------------------
curl_local -fsS -X DELETE "http://$addr/_fake/calls" >/dev/null || die "clear calls before step 3"
cat >"$work/step3-decline.json" <<'JSON'
[{"wait_text":"Authorize additional Cloudflare permissions?","timeout":"60s"},
 {"type":"n"},{"keys":["enter"]},{"expect_exit":1},{"snapshot":"declined"}]
JSON
"$TUI_BIN" --command "$CF_CLI_BIN cloudflare connect --context $dns_proj/$dns_env --config $cfg" \
  --size 180x65 --script "$work/step3-decline.json" --out "$LOG/tui-cf140-decline" --timeout 120s \
  --env "PATH=$work/browser-bin:$PATH" --redact-env KEDGR_CF140_DNS_TOKEN >"$work/step3-driver.log" 2>&1 || die "step 3 decline driver failed" "$(cat "$work/step3-driver.log")"
[ ! -e "$work/browser.events" ] || die "step 3 declined consent opened browser"
declined_creates=$(curl_local -fsS "http://$addr/_fake/calls" | jq '[.[] | select(.Operation=="tokens_create")] | length') || die "count step 3 creates"
[ "$declined_creates" -eq 0 ] || die "step 3 declined consent created tokens"

code=0
out3_dep=$("$BIN" deploy web --version v1 --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || code=$?
[ "$code" -ne 0 ] || die "step 3 protected deploy without Access credential must fail" "$out3_dep"
grep -Fq "kedgr cloudflare connect" <<<"$out3_dep" || die "step 3 deploy refusal missing connect guidance" "$out3_dep"

code=0
out3_ing=$("$BIN" ingress apply --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || code=$?
[ "$code" -ne 0 ] || die "step 3 protected ingress apply without Access credential must fail" "$out3_ing"
grep -Fq "kedgr cloudflare connect" <<<"$out3_ing" || die "step 3 ingress refusal missing connect guidance" "$out3_ing"

state3=$(curl_local -fsS "http://$addr/_fake/state") || die "read fake state after step 3"
jq -e --arg priv "$priv_host" --arg adm "$admin_host" --arg pub "$pub_host" '
  ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$priv or .hostname==$adm)] | length) == 0
  and ([.records["example.com"][]? | select(.name==$priv or .name==$adm)] | length) == 0
  and ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$pub)] | length) == 1
' <<<"$state3" >/dev/null || die "step 3 leaked unprotected route/DNS or broke existing public route" "$state3"
pass "step 3: declined consent opened no browser and refused protected publication with zero public fallback"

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

# 4b. Drive interactive incremental consent through the terminal driver (drops inherited CI).
curl_local -fsS -X DELETE "http://$addr/_fake/calls" >/dev/null || die "clear calls before step 4b"
cat >"$work/step4-upgrade.json" <<'JSON'
[{"wait_text":"Authorize additional Cloudflare permissions?","timeout":"60s"},{"snapshot":"auth-consent"},
 {"type":"y"},{"keys":["enter"]},
 {"wait_text":"Update the managed credential?","timeout":"60s"},{"snapshot":"preview"},
 {"type":"y"},{"keys":["enter"]},{"wait_text":"Cloudflare connected.","timeout":"60s"},
 {"expect_exit":0},{"snapshot":"complete"}]
JSON
"$TUI_BIN" --command "$CF_CLI_BIN cloudflare connect --context $dns_proj/$dns_env --config $cfg" \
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

# The preview shown before the last answer names every grant of the new token.
dns_zone=$(jq -er '.current.zone_ids | select(length == 1) | .[0]' <<<"$st4") || die "read step 4 zone ID"
grants4=("Access: Apps and Policies Write (account)" "Access: Organizations, Identity Providers, and Groups Write (account)"
  "Cloudflare Tunnel Write (account)" "DNS Write (example.com, $dns_zone)" "Zone Read (example.com, $dns_zone)")
shown4=$(awk '$0=="Policy:" {on=1; next} $0=="" {on=0} on' "$LOG/tui-cf140-upgrade/preview.txt") || die "read step 4b preview"
[ "$shown4" = "$(printf '  %s\n' "${grants4[@]}")" ] || die "step 4b preview did not name every grant of the new token" "$(cat "$LOG/tui-cf140-upgrade/preview.txt")"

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
# Manifest was written and linked in step 2b; now that the session holds Access scopes,
# connect resolves the full policy and installs with zero additional browser opens.
# ---------------------------------------------------------------------------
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

# 5b. A second session store with only the DNS profile cannot tell whether step 4's equivalent credential needs updating.
KEDGR_E2E_CLOUDFLARE_STATE_DIR="$work/narrow-oauth" "$CF_CLI_BIN" cloudflare login --permissions dns --no-browser >/dev/null 2>"$work/narrow-login.err" &
narrow_pid=$!
wait_for "narrow login link printed" grep -Eq '^http://127\.0\.0\.1:[0-9]+/oauth/start' "$work/narrow-login.err" || die "wait for narrow login link" "$(cat "$work/narrow-login.err")"
/usr/bin/python3 "$work/browser.py" "$(grep -Eo '^http://127\.0\.0\.1:[0-9]+/oauth/start[^ ]*' "$work/narrow-login.err" | sed -n '1p')" || die "complete narrow OAuth login"
wait "$narrow_pid" || die "narrow cloudflare login failed" "$(cat "$work/narrow-login.err")"
narrow_json=$(KEDGR_E2E_CLOUDFLARE_STATE_DIR="$work/narrow-oauth" "$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --dry-run --json 2>"$work/narrow.err") || die "narrow-session preview failed" "$(cat "$work/narrow.err")"
jq -e '.planned_action=="incomplete" and ((.added_permissions // []) | length)==0 and .unresolved_permissions==$ARGS.positional' --args "${grants4[@]}" <<<"$narrow_json" >/dev/null || die "narrow-session preview did not list the unresolved permissions" "$narrow_json"
pass "step 5b: a narrower session lists the permissions still to be resolved apart from added ones"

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

# 6. A missing Zero Trust organization stops the preview and the migration before a token is created.
creates_before=$(curl_local -fsS "http://$addr/_fake/calls" | jq '[.[] | select(.Operation=="tokens_create")] | length') || die "count tokens before the missing organization"
for args in --dry-run "--confirm $inv_proj/$inv_env"; do
  # The fake answers one organization read per fault.
  curl_local -fsS -X POST -H 'Content-Type: application/json'     --data-binary "$(jq -nc --arg a "$acct_id" '{operation:"access_organizations",account_id:$a,phase:"before",mode:"status",status:404}')"     "http://$addr/_fake/faults" >/dev/null || die "inject missing organization"
  code=0
  # shellcheck disable=SC2086 # The confirmation is a flag and its value.
  outorg=$("$CF_CLI_BIN" cloudflare connect --context "$inv_proj/$inv_env" --config "$cfg" $args 2>&1) || code=$?
  [ "$code" -eq 1 ] || die "missing organization should exit 1 with $args, got $code" "$outorg"
  grep -Fq "Cloudflare Zero Trust organization not found for this account; set up a Cloudflare Zero Trust organization for account $acct_id, then re-run kedgr cloudflare connect --context $inv_proj/$inv_env" <<<"$outorg" || die "missing organization has no next step with $args" "$outorg"
done
creates_after=$(curl_local -fsS "http://$addr/_fake/calls" | jq '[.[] | select(.Operation=="tokens_create")] | length') || die "count tokens after the missing organization"
[ "$creates_after" = "$creates_before" ] || die "missing organization created a token" "$creates_before -> $creates_after"
pass "step 6: a missing Zero Trust organization stops connect before a token is created"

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

# ---------------------------------------------------------------------------
# Step 7: Start deliberate removal, interrupt cleanup, verify reduction & disconnect stay blocked.
# ---------------------------------------------------------------------------
# Seed unrelated external Access policy, external Access app, and unrelated DNS record
# so Step 8 proves cleanup and policy reduction leave external objects untouched.
ext_idp=$(curl_local -fsS "http://$addr/_fake/state" | jq -er '[.identity_providers[] | select(.type=="onetimepin")][0].id') || die "read OTP IDP for external fixture"
ext_pol=$(manual_api POST "accounts/$acct_id/access/policies" '{"name":"external-manual-policy","decision":"allow","include":[{"email":{"email":"ext@example.com"}}]}' | jq -er '.result.id') || die "seed external Access policy"
ext_host="ext-$nonce.example.com"
ext_app=$(manual_api POST "accounts/$acct_id/access/apps" "$(jq -nc --arg h "$ext_host" --arg idp "$ext_idp" --arg p "$ext_pol" '{name:"external-manual-app",type:"self_hosted",destinations:[{type:"public",uri:$h}],allowed_idps:[$idp],auto_redirect_to_identity:true,session_duration:"24h",policies:[{id:$p,precedence:1}]}')" | jq -er '.result.id') || die "seed external Access app"
zone_id=$(manual_api GET "zones?name=example.com" | jq -er '.result[0].id') || die "read example.com zone ID"
ext_dns_name="ext-dns-$nonce.example.com"
ext_dns_id=$(manual_api POST "zones/$zone_id/dns_records" "$(jq -nc --arg n "$ext_dns_name" '{type:"TXT",name:$n,content:"unrelated-record",ttl:1}')" | jq -er '.result.id') || die "seed unrelated DNS record"
ext_before=$(curl_local -fsS "http://$addr/_fake/state" | jq -cS --arg ep "$ext_pol" --arg ea "$ext_app" --arg ed "$ext_dns_id" '{
  policy: .access_policies[$ep],
  app: .access_apps[$ea],
  dns: ([.records["example.com"][]? | select(.id==$ed)] | .[0])
}') || die "capture external resources before cleanup"
jq -e '.policy != null and .app != null and .dns != null' <<<"$ext_before" >/dev/null || die "external resource snapshot missing seeded object" "$ext_before"

# Remove protection deliberately through #671's workflow (overlay removes access declarations).
cat >"$dns_dir/.kedgr/kedgr.$dns_env.yml" <<YML
apps:
  web:
    roles:
      main:
        hostnames: [$pub_host, $priv_host]
  admin:
    kind: compose
    file: admin.compose.yml
    deploy: {verify: false}
    hostnames:
      - hostname: $admin_host
        service: web
        port: 80
YML

# Interrupt Access cleanup mid-way by failing DELETE /access/apps with 500.
writes7_before=$(curl_local -fsS "http://$addr/_fake/state" | jq '.writes | length') || die "count writes before step 7"
curl_local -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "$(jq -nc --arg p "/accounts/$acct_id/access/apps" '{method:"DELETE",prefix:$p,status:500}')" \
  "http://$addr/_fake/fail" >/dev/null || die "inject DELETE /access/apps 500"
code=0
out7_clean=$("$BIN" ingress apply --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || code=$?
[ "$code" -ne 0 ] || die "step 7 interrupted Access cleanup must fail" "$out7_clean"
grep -Fq "Cloudflare Access update failed" <<<"$out7_clean" || die "step 7 missing fixed Access update failure diagnostic" "$out7_clean"
curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || die "clear step 7 fault"

# Confirm the injected DELETE 500 actually ran and left the expected intermediate state:
# tunnel guards removed, while all three Kedgr Access apps (pub, priv, admin) and the policy remain pending cleanup.
state7_mid=$(curl_local -fsS "http://$addr/_fake/state") || die "read fake state after step 7 interruption"
jq -e --argjson from "$writes7_before" --arg pfx "/accounts/$acct_id/access/apps/" --arg pub "$pub_host" --arg priv "$priv_host" --arg adm "$admin_host" '
  any(.writes[$from:][]; .kind=="injected_failure" and .method=="DELETE" and (.path | startswith($pfx)) and .target=="HTTP 500")
  and ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$pub and (.originRequest.access.required // false) == false)] | length) == 1
  and ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$priv and (.originRequest.access.required // false) == false)] | length) == 1
  and ([.configs[.tunnels[0].id].ingress[]? | select(.hostname==$adm and (.originRequest.access.required // false) == false)] | length) == 1
  and ([.access_apps[]? | select(.name | startswith("kedgr:"))] | length) == 3
  and ([.access_policies[]? | select(.name | startswith("kedgr:"))] | length) >= 1
' <<<"$state7_mid" >/dev/null || die "step 7 did not hit injected DELETE 500 or left unexpected intermediate state" "$state7_mid"

st7=$("$CF_CLI_BIN" cloudflare status --context "$dns_proj/$dns_env" --config "$cfg" --json) || die "read step 7 status"
jq -e '.access_outstanding==true and ((.dependencies // []) | index("access") != null)' <<<"$st7" >/dev/null || die "step 7 status missing outstanding access dependency" "$st7"

# Permission reduction preview must still retain both Access permissions while cleanup is incomplete.
prev7=$("$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --dry-run --json 2>"$work/step7-prev.err") || die "step 7 connect preview failed" "$(cat "$work/step7-prev.err")"
jq -e '.cloudflare_access==true and .planned_action=="noop" and ((.removed_permissions // []) | length) == 0' <<<"$prev7" >/dev/null || die "step 7 did not retain Access permissions during interrupted cleanup" "$prev7"

# Disconnect must remain blocked while Access state is outstanding.
curl_local -fsS -X DELETE "http://$addr/_fake/calls" >/dev/null || die "clear calls before step 7 disconnect"
code=0
disc7=$("$CF_CLI_BIN" cloudflare disconnect --context "$dns_proj/$dns_env" --config "$cfg" --confirm "$dns_proj/$dns_env" --json 2>"$work/step7-disc.err") || code=$?
[ "$code" -eq 1 ] || die "step 7 disconnect during interrupted cleanup should exit 1, got $code" "$disc7"
jq -e '.outcome_state=="blocked"' <<<"$disc7" >/dev/null || die "step 7 disconnect unexpected JSON" "$disc7"
grep -Fq "access" "$work/step7-disc.err" || die "step 7 disconnect stderr missing access dependency" "$(cat "$work/step7-disc.err")"
disc7_dels=$(curl_local -fsS "http://$addr/_fake/calls" | jq '[.[] | select(.Operation=="tokens_delete")] | length') || die "count step 7 deletes"
[ "$disc7_dels" -eq 0 ] || die "step 7 blocked disconnect deleted tokens"
pass "step 7: interrupted Access cleanup kept permissions retained and blocked disconnect"

# ---------------------------------------------------------------------------
# Step 8: Finish cleanup, preview reduction, replace to smaller policy, confirm external objects untouched.
# ---------------------------------------------------------------------------
out8_clean=$("$BIN" ingress apply --project "$dns_proj" -e "$dns_env" --config "$cfg" --manifest-dir "$dns_dir/.kedgr" 2>&1) || die "step 8 finish Access cleanup failed" "$out8_clean"
st8_pre=$("$CF_CLI_BIN" cloudflare status --context "$dns_proj/$dns_env" --config "$cfg" --json) || die "read step 8 pre-reduction status"
jq -e '((.access_outstanding // false) == false) and ((.dependencies // []) | index("access") == null)' <<<"$st8_pre" >/dev/null || die "step 8 status still reports outstanding access after cleanup" "$st8_pre"

prev8=$("$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --dry-run --json 2>"$work/step8-prev.err") || die "step 8 reduction preview failed" "$(cat "$work/step8-prev.err")"
jq -e '((.cloudflare_access // false) == false) and .planned_action=="replace" and ((.removed_permissions // []) | length) == 2' <<<"$prev8" >/dev/null || die "step 8 preview did not show 2 removed Access permissions" "$prev8"

red8=$("$CF_CLI_BIN" cloudflare connect --context "$dns_proj/$dns_env" --config "$cfg" --confirm "$dns_proj/$dns_env" --json 2>"$work/step8-red.err") || die "step 8 reduction connect failed" "$(cat "$work/step8-red.err")"
jq -e '.outcome_state=="connected" and .credential_installed==true and .credential_confirmed==true and .retirement_pending==false' <<<"$red8" >/dev/null || die "step 8 reduction unexpected outcome" "$red8"

st8_post=$("$CF_CLI_BIN" cloudflare status --context "$dns_proj/$dns_env" --config "$cfg" --json) || die "read step 8 post-reduction status"
jq -e --arg acct "com.cloudflare.api.account.$acct_id" --arg old "$token2_id" '
  .mode=="managed"
  and .previous==null
  and .current.id != $old
  and ((.current.access_permissions // false) == false)
  and ([.current.policy.policies[] | select(.resource==$acct) | .group_ids[]] | sort) == ["10000000000000000000000000000001"]
' <<<"$st8_post" >/dev/null || die "step 8 post-reduction policy still carries Access permissions" "$st8_post"

# Confirm external Access policy, external Access app, and unrelated DNS record remain completely unchanged.
state8=$(curl_local -fsS "http://$addr/_fake/state") || die "read fake state after step 8"
jq -e '
  ([.access_apps[]? | select(.name | startswith("kedgr:"))] | length) == 0
  and ([.access_policies[]? | select(.name | startswith("kedgr:"))] | length) == 0
' <<<"$state8" >/dev/null || die "step 8 left Kedgr Access objects behind" "$state8"
ext_after=$(jq -cS --arg ep "$ext_pol" --arg ea "$ext_app" --arg ed "$ext_dns_id" '{
  policy: .access_policies[$ep],
  app: .access_apps[$ea],
  dns: ([.records["example.com"][]? | select(.id==$ed)] | .[0])
}' <<<"$state8") || die "capture external resources after cleanup"
[ "$ext_before" = "$ext_after" ] || die "step 8 altered external Access objects or unrelated DNS record" "before: $ext_before"$'\n'"after:  $ext_after"
pass "step 8: finished cleanup, reduced credential to smaller policy, and left external Access and DNS intact"

# ---------------------------------------------------------------------------
# Step 9: Log out locally; run protected deployment and faulted recovery using agent child credential alone.
# ---------------------------------------------------------------------------
"$CF_CLI_BIN" cloudflare logout >/dev/null 2>"$work/step9-logout.err" || die "step 9 cloudflare logout failed" "$(cat "$work/step9-logout.err")"
curl_local -fsS -X DELETE "http://$addr/_fake/calls" >/dev/null || die "clear calls before step 9"

out9_dep=$("$BIN" deploy web --version v1 --project "$nodns_proj" -e "$nodns_env" --config "$cfg" --manifest-dir "$nodns_dir/.kedgr" 2>&1) || die "step 9 post-logout deploy failed" "$out9_dep"
nodns_deployed=1

# Fault POST /access/apps with 500 to exercise protected recovery after logout, then clear and retry.
writes9_before=$(curl_local -fsS "http://$addr/_fake/state" | jq '.writes | length') || die "count writes before step 9"
curl_local -fsS -X POST -H 'Content-Type: application/json' \
  --data-binary "$(jq -nc --arg p "/accounts/$acct_id/access/apps" '{method:"POST",prefix:$p,status:500}')" \
  "http://$addr/_fake/fail" >/dev/null || die "inject step 9 POST /access/apps 500"
code=0
out9_fail=$("$BIN" ingress apply --project "$nodns_proj" -e "$nodns_env" --config "$cfg" --manifest-dir "$nodns_dir/.kedgr" 2>&1) || code=$?
[ "$code" -ne 0 ] || die "step 9 faulted protected ingress apply must fail" "$out9_fail"
grep -Fq "Cloudflare Access update failed" <<<"$out9_fail" || die "step 9 missing fixed Access update failure diagnostic" "$out9_fail"
curl_local -fsS -X DELETE "http://$addr/_fake/fail" >/dev/null || die "clear step 9 fault"

# Confirm the injected POST 500 actually ran and left the expected intermediate state:
# Kedgr policy created, while zero Access app and zero unprotected tunnel rule exist for nodns_host.
state9_mid=$(curl_local -fsS "http://$addr/_fake/state") || die "read fake state after step 9 fault"
jq -e --argjson from "$writes9_before" --arg path "/accounts/$acct_id/access/apps" --arg h "$nodns_host" '
  any(.writes[$from:][]; .kind=="injected_failure" and .method=="POST" and .path==$path and .target=="HTTP 500")
  and ([.access_policies[]? | select(.name | startswith("kedgr:"))] | length) >= 1
  and ([.access_apps[]? | select(.destinations[0].uri==$h)] | length) == 0
  and ([.configs[]?.ingress[]? | select(.hostname==$h)] | length) == 0
' <<<"$state9_mid" >/dev/null || die "step 9 did not hit injected POST 500 or left unexpected intermediate state" "$state9_mid"

out9_ok=$("$BIN" ingress apply --project "$nodns_proj" -e "$nodns_env" --config "$cfg" --manifest-dir "$nodns_dir/.kedgr" 2>&1) || die "step 9 post-logout recovery ingress apply failed" "$out9_ok"
state9=$(curl_local -fsS "http://$addr/_fake/state") || die "read fake state after step 9"
jq -e --arg h "$nodns_host" '
  ([.access_apps[]? | select(.destinations[0].uri==$h)] | length) == 1
  and ([.configs[]?.ingress[]? | select(.hostname==$h and .originRequest.access.required==true)] | length) == 1
' <<<"$state9" >/dev/null || die "step 9 post-logout protected deployment did not publish guarded route" "$state9"

calls9=$(curl_local -fsS "http://$addr/_fake/calls") || die "read step 9 fake calls"
jq -e '
  ([.[] | select(.Operation=="authorize" or .Operation=="exchange" or .Operation=="refresh" or .Operation=="revoke" or .Operation=="tokens_create" or .Operation=="tokens_delete" or .Operation=="tokens_list" or .Operation=="tokens_get")] | length) == 0
' <<<"$calls9" >/dev/null || die "step 9 made OAuth calls after local logout" "$calls9"
pass "step 9: post-logout protected deployment and faulted recovery succeeded with child credential alone and zero OAuth calls"

finish
