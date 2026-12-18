#!/bin/bash
# Cloudflare choices in the secret guide, plus C2's read-only setup guidance.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
export FS_HOME="$RUN/cloudflare-guided-home" FS_DOCKER_HOST="unix://$SOCK" DOCKER_CONFIG="$E2E_ROOT/docker-config"
export HOME="$FS_HOME"
mkdir -p "$FS_HOME/bin" || exit 1
ln -sf "$DOCKER_BIN" "$FS_HOME/bin/docker" || exit 1
export PATH="$FS_HOME/bin:/usr/bin:/bin"
work=$(mktemp -d "$RUN/cloudflare-guided.XXXXXXXX") || exit 1
fixture="$REPO/test/fakeserver/fakeserver.sh"
scope=$(printf '%s' "$PROJECT/$ENVN" | sha256sum | cut -c1-8)
nonce=$(printf '%s' "$work" | sha256sum | cut -c1-16)
server="g${scope}-${nonce}"
cf_pid="$work/fake.pid"
cf_log="$LOG/cloudflare-guided-fake.log"
started=""; fake_started=""; agent_changed=""
die() { fail "$1" "${2:-}"; exit 1; }
cleanup() {
	local code=$?
	if [ -n "$agent_changed" ]; then
	  stop_agent >/dev/null 2>&1 || :
	  cp "$work/agent.before" "$RUN/agent.json" || echo "could not restore agent configuration" >&2
	  if [ "$code" -eq 0 ]; then start_agent >/dev/null 2>&1 || echo "could not restart restored agent" >&2; fi
	fi
  if [ -n "$fake_started" ]; then stop_proc "$cf_pid" "$CF_BIN" || :; fi
  if [ -n "$started" ]; then bash "$fixture" rm "$server" >/dev/null 2>&1 || echo "could not remove setup fixture" >&2; fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT
existing=$(d ps -aq --no-trunc --filter "name=^/${server}\$") || die "list SSH fixtures"
[ -z "$existing" ] || die "SSH fixture already exists"
volumes=$(d volume ls -q) || die "list SSH fixture volumes"
for volume in "$server-docker" "$server-containerd"; do
  if printf '%s\n' "$volumes" | grep -Fxq -- "$volume"; then die "SSH fixture volume already exists"; fi
done
started=1
bash "$fixture" start "$server" >/dev/null || die "start SSH fixture"
export SETUP_SSH_LOG="$work/ssh.log"
cat >"$FS_HOME/bin/ssh" <<'SH'
#!/bin/sh
printf 'setup SSH call\n' >> "$SETUP_SSH_LOG"
exec /usr/bin/ssh -F "$FS_HOME/.ssh/config" "$@"
SH
chmod 700 "$FS_HOME/bin/ssh" || die "instrument SSH fixture"
(umask 077; openssl rand -hex 32 >"$work/token") || die "create fake token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account acct-139 -token-file "$work/token" -zones example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "setup fake ready" grep -Eq "$serving" "$cf_log" || die "start setup fake"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | head -n 1)
[ -n "$addr" ] || die "read setup fake address"
cloudflare_oauth_runtime "http://$addr" files || die "configure setup fake"
export KEDGR_CLOUDFLARE_API_URL="http://$addr/client/v4"
mkdir -p "$work/manifest" || die "create manifest directory"
cat >"$work/manifest/kedgr.yml" <<YML
project: $PROJECT
network: $NETWORK
apps:
  web:
    kind: image
    image: nginx
    roles:
      main:
        port: 80
        hostnames: [web.example.com]
YML
cat >"$work/manifest/kedgr.$ENVN.yml" <<YML
servers:
  primary:
    ssh: ops@$server
ingress:
  cloudflare:
    image: cloudflare/cloudflared:2026.11.0
    api_token_secret: CLOUDFLARE_API_TOKEN
YML
cp "$work/manifest/kedgr.yml" "$work/base.before" || die "capture base manifest"
cp "$work/manifest/kedgr.$ENVN.yml" "$work/overlay.before" || die "capture overlay manifest"
"$CF_CLI_BIN" setup -e "$ENVN" --manifest-dir "$work/manifest" --config "$work/config.json" >"$work/out" 2>"$work/err" </dev/null
code=$?
expect_code "missing account stops setup" 1 "$code" "$(cat "$work/err")"
for text in "under the ingress.cloudflare mapping in kedgr.$ENVN.yml" 'account_id: <YOUR_CLOUDFLARE_ACCOUNT_ID>' 'Replace <YOUR_CLOUDFLARE_ACCOUNT_ID>' 'kedgr cloudflare login' 'kedgr cloudflare accounts'; do
  grep -Fq "$text" "$work/err" || die "missing setup guidance" "$text"
done
pass "setup names the exact overlay and account placeholder"
if [ -s "$work/out" ] || [ -e "$work/config.json" ] || [ -e "$work/ssh.log" ]; then die "setup started work before manifest validation"; fi
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read setup fake calls"
jq -e 'length == 0' <<<"$calls" >/dev/null || die "setup contacted Cloudflare"
d logs "$server" >"$work/ssh-fixture.log" 2>&1 || die "read SSH fixture log"
if grep -Eq 'Accepted publickey|Starting session' "$work/ssh-fixture.log"; then die "setup started an SSH session"; fi
cmp -s "$work/base.before" "$work/manifest/kedgr.yml" || die "setup changed base manifest"
cmp -s "$work/overlay.before" "$work/manifest/kedgr.$ENVN.yml" || die "setup changed overlay manifest"
count=$(find "$work/manifest" -type f | wc -l) || die "list manifest sources"
[ "$count" -eq 2 ] || die "setup wrote another source file"
pass "setup leaves sources unchanged without Cloudflare or activation"
# Apply the printed YAML field after replacing its explicitly marked placeholder.
sed -n '/^    account_id: /p' "$work/err" | sed 's/<YOUR_CLOUDFLARE_ACCOUNT_ID>/acct-139/' >>"$work/manifest/kedgr.$ENVN.yml"
"$CF_CLI_BIN" config validate -e "$ENVN" --manifest-dir "$work/manifest" >"$work/validate.out" 2>"$work/validate.err"
code=$?
expect_code "applying setup snippet passes strict validation" 0 "$code" "$(cat "$work/validate.err")"
# C1 steps 1-5, 7 and 8. Each environment starts with its own empty encrypted state.
umask 077
cfg="$work/guide-config.json"
agent_url=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url' "$RUN/admin.json") || die "read guide agent URL"
printf '{"projects":{}}\n' >"$cfg" || die "create guide configuration"
cp "$RUN/agent.json" "$work/agent.before" || die "capture agent configuration"
stop_agent || die "stop agent before adding guide environments"
agent_changed=1
for mode in signin saved manual later held; do
  en="$ENVN-$mode"
  var="KEDGR_CF139_${mode^^}_TOKEN"
  extra=()
  if [ "$mode" = held ]; then extra=(--agent); fi
  generated=$("$BIN" agent token --project "$PROJECT" -e "$en" --name guide --scope admin "${extra[@]}") || die "generate guide credential"
  token=$(sed -n 's/^token: //p' <<<"$generated")
  entry=$(sed -n '3p' <<<"$generated")
  [[ $token == bty.* && $entry == \{* ]] || die "invalid generated guide credential"
  export "$var=$token"
  unset token generated
  mkdir -p "$work/$en/state" || die "create guide state directory"
  openssl rand 32 >"$work/$en/key" || die "create guide encryption key"
  jq --arg p "$PROJECT" --arg e "$en" --arg d "$work/$en/state" --arg k "$work/$en/key" --argjson t "$entry" --arg mode "$mode" --arg url "http://$addr/client/v4" '
    .cloudflare_api_url = $url | .environments += [{project:$p,environment:$e,state_dir:$d,key_file:$k,tokens:[$t],protected:($mode=="held")}]
  ' "$RUN/agent.json" >"$work/agent.next" || die "add guide environment"
  cp "$work/agent.next" "$RUN/agent.json" || die "write guide agent configuration"
  jq --arg p "$PROJECT" --arg e "$en" --arg u "$agent_url" --arg v "$var" '.projects[$p].environments[$e]={url:$u,token_env:$v}' "$cfg" >"$work/config.next" || die "add guide target"
  cp "$work/config.next" "$cfg" || die "write guide target"
  cat >"$work/$en/kedgr.yml" <<YML
project: $PROJECT
network: $NETWORK
ingress:
  cloudflare:
    account_id: acct-139
    api_token_secret: CF_TOKEN
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: nginx
    roles:
      main:
        port: 80
        hostnames: [web.example.com]
YML
  if [ "$mode" = held ]; then
    printf '    env:\n      secret: [Z_AFTER]\n' >>"$work/$en/kedgr.yml" || die "add held guide follow-up"
  fi
done
start_agent >/dev/null || die "start isolated guide environments"

# The fake browser completes redirects in memory, without putting authorization
# codes in child arguments, logs, or captured terminal frames.
mkdir -p "$work/browser-bin" || die "create fake browser"
printf '{"origin":"http://%s"}\n' "$addr" >"$work/browser-config.json" || die "configure fake browser"
cat >"$work/browser.py" <<'PY'
import json, pathlib, sys, urllib.error, urllib.request
root = pathlib.Path(__file__).parent
origin = json.loads((root / "browser-config.json").read_text())["origin"]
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
    from urllib.parse import urlsplit
    callback = "http://" + urlsplit(start).netloc + "/oauth/callback"
    body = {"client_id":"000000000000000000000000000000a1", "grant_id":"grant-139", "redirect_uri":callback,
            "scopes":["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
            "accounts":["acct-139"], "account_fixtures":[{"id":"acct-139","name":"Guide account"}],
            "zone_fixtures":[{"account_id":"acct-139","name":"example.com"}]}
    request = urllib.request.Request(origin + "/_fake/oauth", data=json.dumps(body).encode(), headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        response.read()
    with urllib.request.urlopen(location(location(start)), timeout=30) as response:
        response.read()
    with (root / "browser.events").open("a") as events:
        events.write("authorized\n")
except Exception:
    sys.stderr.write("fake browser could not complete authorization\n")
    sys.exit(1)
PY
printf '#!/bin/sh\nexec /usr/bin/python3 "%s/browser.py" "$1"\n' "$work" >"$work/browser-bin/xdg-open" || die "write fake browser launcher"
chmod 700 "$work/browser-bin/xdg-open" || die "make fake browser executable"
cat >"$work/signin.json" <<'JSON'
[{"wait_text":"Choose [1-3]:"},{"type":"1"},{"keys":["enter"]},
 {"wait_text":"Create and install this credential?","timeout":"60s"},{"snapshot":"preview"},
 {"type":"y"},{"keys":["enter"]},{"wait_text":"Cloudflare connected.","timeout":"60s"},
 {"expect_exit":0},{"snapshot":"complete"}]
JSON
guide() {
  local name=$1 mode=$2 script=$3 en="$ENVN-$2" var="KEDGR_CF139_${2^^}_TOKEN"
  CI= "$TUI_BIN" --command "$CF_CLI_BIN secret set ${4:-} -e $en --project $PROJECT --config $cfg --manifest-dir $work/$en" \
    --size 180x65 --script "$script" --out "$LOG/tui-cloudflare-$name" --timeout 120s \
    --env "PATH=$work/browser-bin:$PATH" --redact-env "$var" --redact-env KEDGR_CF139_MANUAL_VALUE >"$work/$name-driver.log" 2>&1
}
for mode in signin saved; do
  guide "$mode" "$mode" "$work/signin.json" || die "$mode managed guide failed" "terminal driver did not complete"
  status=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN-$mode" --config "$cfg" --json) || die "read managed guide status"
  jq -e '.mode=="managed" and .current.account_id=="acct-139" and .secret_name=="CF_TOKEN"' <<<"$status" >/dev/null || die "agent did not receive managed guide credential"
done
count=$(wc -l <"$work/browser.events") || die "read browser events"
[ "$count" -eq 1 ] || die "saved session started another authorization"
pass "guide signs in once and reuses the saved session on the selected targets"
cat >"$work/healthy.json" <<'JSON'
[{"wait_text":"every secret the manifest needs is stored"},{"expect_exit":0},{"snapshot":"complete"}]
JSON
guide healthy signin "$work/healthy.json" || die "healthy credential guide failed"
if grep -Fq 'Sign in with Cloudflare' "$LOG/tui-cloudflare-healthy/complete.txt"; then die "healthy credential prompted"; fi
pass "healthy stored credential skips the Cloudflare choice"
export KEDGR_CF139_MANUAL_VALUE=$(cat "$work/token")
jq -n --arg value "$KEDGR_CF139_MANUAL_VALUE" '[{wait_text:"Choose [1-3]:"},{type:"2"},{keys:["enter"]},
 {wait_text:"Value of CF_TOKEN (hidden"},{type:$value},{keys:["enter"]},
 {wait_text:"stored CF_TOKEN"},{expect_exit:0},{snapshot:"complete"}]' >"$work/manual.json" || die "prepare manual guide"
guide manual manual "$work/manual.json" || die "manual credential guide failed"
cat >"$work/later.json" <<'JSON'
[{"wait_text":"Choose [1-3]:"},{"type":"3"},{"keys":["enter"]},
 {"wait_text":"skipped CF_TOKEN"},{"expect_exit":1},{"snapshot":"complete"}]
JSON
guide later later "$work/later.json" || die "deferred credential guide failed"
out=$("$BIN" secret list -e "$ENVN-later" --project "$PROJECT" --config "$cfg" --manifest-dir "$work/$ENVN-later" --json) || die "read deferred guide inventory"
jq -e '.secrets|length==0' <<<"$out" >/dev/null || die "later stored a credential"
pass "manual entry and configure later preserve their stored and unmet outcomes"
# C1 step 7: named interactive entry uses the choice; piped input keeps the legacy path.
guide named-later later "$work/later.json" CF_TOKEN || die "named deferred credential guide failed"
for text in 'Sign in with Cloudflare' 'Enter an existing API token' 'Configure later'; do
  grep -Fq "$text" "$LOG/tui-cloudflare-named-later/complete.txt" || die "named choice missing" "$text"
done
out=$("$BIN" secret list -e "$ENVN-later" --project "$PROJECT" --config "$cfg" --manifest-dir "$work/$ENVN-later" --json) || die "read named deferred inventory"
jq -e '.secrets|length==0' <<<"$out" >/dev/null || die "named later stored a credential"
calls_before=$(curl_local -f "http://$addr/_fake/calls") || die "read calls before named pipes"
printf '%s\r\n' "$KEDGR_CF139_MANUAL_VALUE" | "$CF_CLI_BIN" secret set CF_TOKEN -e "$ENVN-later" --project "$PROJECT" --config "$cfg" --manifest-dir "$work/$ENVN-later" >"$work/named.out" 2>"$work/named.err"
code=$?
expect_code "named CRLF pipe stores the manual token" 0 "$code" "$(cat "$work/named.err")"
out=$("$BIN" secret list -e "$ENVN-later" --project "$PROJECT" --config "$cfg" --manifest-dir "$work/$ENVN-later" --json) || die "read named manual inventory"
jq -e '(.secrets|length==1) and .secrets[0].name=="CF_TOKEN" and .secrets[0].registry==""' <<<"$out" >/dev/null || die "named pipe did not store a manual credential"
printf '%s\nsecond\n' "$KEDGR_CF139_MANUAL_VALUE" | "$CF_CLI_BIN" secret set CF_TOKEN -e "$ENVN-later" --project "$PROJECT" --config "$cfg" --manifest-dir "$work/$ENVN-later" >"$work/multiline.out" 2>"$work/multiline.err"
code=$?
expect_code "named multiline pipe is refused" 1 "$code" "$(cat "$work/multiline.err")"
grep -Fq 'the secret must be one line: a piped value may end with one LF or CRLF' "$work/multiline.err" || die "named pipe lost one-line guidance"
calls_after=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after named pipes"
[ "$calls_before" = "$calls_after" ] || die "named pipes contacted Cloudflare"
count=$(wc -l <"$work/browser.events") || die "read named browser events"
[ "$count" -eq 1 ] || die "named legacy or later flow opened a browser"
pass "named choices defer without storage and CRLF and multiline pipes keep legacy behavior"
cat >"$work/held.json" <<'JSON'
[{"wait_text":"Choose [1-3]:"},{"type":"1"},{"keys":["enter"]},
 {"wait_text":"Create and install this credential?","timeout":"60s"},{"type":"y"},{"keys":["enter"]},
 {"wait_text":"held for approval:","timeout":"60s"},{"expect_exit":3},{"snapshot":"complete"}]
JSON
guide held held "$work/held.json" || die "held guide did not stop at exitHeld"
out=$("$BIN" secret list -e "$ENVN-held" --project "$PROJECT" --config "$cfg" --manifest-dir "$work/$ENVN-held" --json) || die "read held guide inventory"
jq -e '(.secrets|length==0) and any(.missing[];.name=="Z_AFTER")' <<<"$out" >/dev/null || die "held guide continued to another mutation"
pass "held guide stops before configuring another secret"
if ! python3 - "$LOG" "$work/token" <<'PY'
import pathlib, re, sys
token = pathlib.Path(sys.argv[2]).read_bytes().strip()
pattern = re.compile(rb"fake-(?:access|refresh|code|child)-[0-9a-f]{32}")
for path in pathlib.Path(sys.argv[1]).rglob("*"):
    if path.is_file():
        data = path.read_bytes()
        if token in data or pattern.search(data):
            sys.exit(1)
PY
then die "Cloudflare credential appeared in captured output"; fi
pass "guide and SSH fixture artifacts contain no Cloudflare credential sentinels"
# C2 later: activated-target choices, held next steps and rerun setup.
finish
