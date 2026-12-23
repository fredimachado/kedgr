#!/bin/bash
# Cloudflare choices in the secret guide, plus setup's refusal of an invalid Cloudflare block before it starts work.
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
  if [ -n "${forward_started:-}" ]; then stop_proc "$work/forward.pid" /usr/bin/ssh || :; fi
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
  if grep -Fxq -- "$volume" <<<"$volumes"; then die "SSH fixture volume already exists"; fi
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
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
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
    api_token_secret: bad/name
YML
cp "$work/manifest/kedgr.yml" "$work/base.before" || die "capture base manifest"
cp "$work/manifest/kedgr.$ENVN.yml" "$work/overlay.before" || die "capture overlay manifest"
"$CF_CLI_BIN" setup -e "$ENVN" --manifest-dir "$work/manifest" --config "$work/config.json" >"$work/out" 2>"$work/err" </dev/null
code=$?
expect_code "malformed token secret name stops setup" 1 "$code" "$(cat "$work/err")"
for text in "kedgr.$ENVN.yml:7:" 'ingress.cloudflare.api_token_secret' 'invalid Cloudflare ingress'; do
  grep -Fq "$text" "$work/err" || die "missing manifest problem" "$text"
done
pass "setup names the overlay line and key of the problem"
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
# Restore the image-only block: neither the account nor the secret name is needed.
sed '/api_token_secret:/d' "$work/overlay.before" >"$work/manifest/kedgr.$ENVN.yml" || die "repair the overlay"
"$CF_CLI_BIN" config validate -e "$ENVN" --manifest-dir "$work/manifest" >"$work/validate.out" 2>"$work/validate.err"
code=$?
expect_code "the image-only manifest passes strict validation" 0 "$code" "$(cat "$work/validate.err")"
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
  # Manual entry runs without an account, so Kedgr has nothing to check the token against.
  if [ "$mode" = manual ]; then
    sed -i '/^    account_id:/d' "$work/$en/kedgr.yml" || die "omit the account for manual entry"
  fi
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
  grep -Fq '<span style="font-weight:bold">Cloudflare</span>' "$LOG/tui-cloudflare-$mode/preview.html" || die "$mode guide heading did not reach the terminal in bold"
  grep -Eq '<span style="color:#[[:xdigit:]]{6}">1\.</span>' "$LOG/tui-cloudflare-$mode/preview.html" || die "$mode guide menu number did not reach the terminal in color"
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
awk '/not checked: the manifest omits ingress\.cloudflare\.account_id\./ {note=NR} /stored CF_TOKEN/ {stored=NR} END {exit !(note && stored>note)}' "$LOG/tui-cloudflare-manual/complete.txt" || die "manual entry without an account lost its unchecked note"
pass "manual entry without an account says the token was not checked, then stores it"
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
# C2: the activated SSH fixture agent uses the fake API through a loopback tunnel.
# A fixture-only pre-start script supplies its endpoint; setup and its binary are unchanged.
ip=$(bash "$fixture" ip "$server") || die "read setup fixture IP"
bash "$fixture" install-docker "$server" >"$LOG/cloudflare-setup-docker.log" 2>&1 || die "install fixture Docker"
spawn "$work/forward.pid" "$work/forward.log" /usr/bin/ssh -F "$FS_HOME/.ssh/config" -N -o ExitOnForwardFailure=yes -R "18443:127.0.0.1:${addr##*:}" "ops@$server"
forward_started=1
wait_for "setup fake tunnel ready" d exec "$server" curl -fsS -o /dev/null http://127.0.0.1:18443/_fake/calls || die "forward setup fake API"
d exec -i "$server" sh -s <<'SH' || die "configure fixture API pre-start"
mkdir -p /usr/local/libexec /etc/systemd/system/kedgr.service.d
cat >/usr/local/libexec/cf139-config <<'SCRIPT'
#!/bin/sh
umask 077
if [ -e /run/cf139-fail-once ]; then rm /run/cf139-fail-once; exit 1; fi
awk 'NR==1 {print; print "  \"cloudflare_api_url\": \"http://127.0.0.1:18443/client/v4\","; next} !/"cloudflare_api_url":/' /etc/kedgr/agent.json >/etc/kedgr/cf139-next
cat /etc/kedgr/cf139-next >/etc/kedgr/agent.json
rm /etc/kedgr/cf139-next
SCRIPT
chmod 700 /usr/local/libexec/cf139-config
printf '[Service]\nExecStartPre=+/usr/local/libexec/cf139-config\n' >/etc/systemd/system/kedgr.service.d/cf139.conf
systemctl daemon-reload
SH
setup_cfg="$work/setup-config.json"
# Step 6: rerun the image-only manifest restored above.
"$CF_CLI_BIN" setup -e "$ENVN" --listen "$ip:7710" --manifest-dir "$work/manifest" --config "$setup_cfg" >"$work/setup-bootstrap.out" 2>"$work/setup-bootstrap.err" </dev/null
code=$?
expect_code "image-only manifest activates normally" 0 "$code" "setup did not complete"
setup_admin() {
  local en=$1 screen=$2 var value
  var=$(jq -er --arg p "$PROJECT" --arg e "$en" '.projects[$p].environments[$e].token_env' "$setup_cfg") || return 1
  value=$(sed -n 's/.*admin token for .*: \(bty\.[a-z0-9.-]*\).*/\1/p' "$screen" | sed -n '1p')
  [[ $var =~ ^[A-Z0-9_]+$ && $value == bty.* ]] || return 1
  export "$var=$value"
}
setup_admin "$ENVN" "$work/setup-bootstrap.out" || die "capture bootstrap admin token"
mkdir -m 700 "$work/setup-oauth" || die "isolate setup login"
export KEDGR_E2E_CLOUDFLARE_STATE_DIR="$work/setup-oauth"
cat >"$work/setup-signin.json" <<'JSON'
[{"wait_text":"Choose [1-3]:","timeout":"100s"},{"snapshot":"choice"},{"type":"1"},{"keys":["enter"]},
 {"wait_text":"Create and install this credential?","timeout":"60s"},{"snapshot":"preview"},{"type":"y"},{"keys":["enter"]},
 {"wait_text":"Cloudflare connected.","timeout":"60s"},{"wait_text":"deploy every app in depends_on order"},{"expect_exit":0},{"snapshot":"complete"}]
JSON
jq -n --arg value "$KEDGR_CF139_MANUAL_VALUE" '[{wait_text:"Choose [1-3]:",timeout:"100s"},{type:"2"},{keys:["enter"]},
 {wait_text:"Value of CF_TOKEN (hidden"},{type:$value},{keys:["enter"]},{wait_text:"stored CF_TOKEN"},
 {wait_text:"deploy every app in depends_on order"},{expect_exit:0},{snapshot:"complete"}]' >"$work/setup-manual.json" || die "prepare setup manual entry"
cat >"$work/setup-later.json" <<'JSON'
[{"wait_text":"Choose [1-3]:","timeout":"100s"},{"type":"3"},{"keys":["enter"]},
 {"wait_text":"set the secrets still missing (CF_TOKEN):"},{"expect_exit":0},{"snapshot":"complete"}]
JSON
setup_failure() {
  local mode=$1 frame
  mkdir -p "$LOG/cloudflare-setup-$mode-failure" || return 1
  grep '^tuidriver:' "$work/setup-$mode-driver.log" |
    sed -E 's/bty\.[A-Za-z0-9._-]+/[redacted]/g; s/[0-9A-Fa-f]{32,}/[redacted]/g' >"$LOG/cloudflare-setup-$mode-failure/driver.txt" || :
  for frame in "$work/setup-$mode"/*.txt; do
    [ -f "$frame" ] || continue
    awk '
      /^(ok|changed|would_change|skipped|failed|[|\/\\-]) +(connect|check|docker|swarm|network|user|binary|trivy|key|token|config|service|cli_config|cli_token|verify|cli_key)( |$)/ {print $1,$2;next}
      /^admin token for / {print "admin token shown";next}
      /^(secrets|next steps):$/ {print;next}
      /Choose \[1-3\]:/ {print "Cloudflare choice shown";next}
      /Create and install this credential\?/ {print "Cloudflare consent shown";next}
      /Cloudflare connected\./ {print "Cloudflare connected";next}
      /^(stored|skipped) CF_TOKEN/ {print $1,"CF_TOKEN"}
    ' "$frame" >>"$LOG/cloudflare-setup-$mode-failure/steps.txt" || return 1
  done
  die "interactive $mode setup failed" "see cloudflare-setup-$mode-failure"
}
for mode in signin saved manual later; do
  en="$ENVN-setup-$mode"
  mkdir -p "$work/$en" || die "create setup manifest directory"
  sed "s/^network:.*/network: $PROJECT-$en/" "$work/$ENVN-later/kedgr.yml" >"$work/$en/kedgr.yml" || die "prepare setup manifest"
  script="$work/setup-$mode.json"; if [ "$mode" = saved ]; then script="$work/setup-signin.json"; fi
  CI= "$TUI_BIN" --command "$CF_CLI_BIN setup -e $en --host ops@$server --listen $ip:7710 --manifest-dir $work/$en --config $setup_cfg" \
    --size 300x100 --script "$script" --out "$work/setup-$mode" --timeout 180s \
    --env "PATH=$work/browser-bin:$PATH" --redact-env KEDGR_CF139_MANUAL_VALUE >"$work/setup-$mode-driver.log" 2>&1 || setup_failure "$mode"
  screen="$work/setup-$mode/complete.txt"
  setup_admin "$en" "$screen" || die "capture activated setup credential"
  if [ "$mode" = signin ] || [ "$mode" = saved ]; then
    awk '/setup of / {activation=NR} /Cloudflare connected\./ {connection=NR} END {exit !(activation && connection>activation)}' "$screen" || die "Cloudflare sign-in preceded activation"
    status=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$en" --config "$setup_cfg" --json) || die "read activated credential status"
    jq -e '.mode=="managed" and .current.account_id=="acct-139" and .secret_name=="CF_TOKEN"' <<<"$status" >/dev/null || die "activated target did not receive managed credential"
    if grep -Fq 'set the secrets ' "$screen"; then die "completed setup retained missing-secret next steps"; fi
  else
    out=$("$BIN" secret list -e "$en" --project "$PROJECT" --config "$setup_cfg" --manifest-dir "$work/$en" --json) || die "read setup guide inventory"
    if [ "$mode" = manual ]; then jq -e 'any(.secrets[];.name=="CF_TOKEN")' <<<"$out" >/dev/null || die "setup manual entry not stored";
    else jq -e '.secrets|length==0' <<<"$out" >/dev/null || die "deferred setup stored a credential"; fi
  fi
  # Keep only non-secret setup/guide facts in durable artifacts.
  grep -E '^setup of |Cloudflare connected\.|skipped CF_TOKEN|stored CF_TOKEN|set the secrets still missing' "$screen" >"$LOG/cloudflare-setup-$mode.txt" || die "capture setup outcome facts"
done
count=$(wc -l <"$work/browser.events") || die "read setup browser events"
[ "$count" -eq 2 ] || die "setup did not reuse its saved login"
pass "activated setup targets support sign-in, saved login, manual entry and later next steps"
calls_before=$(curl_local -f "http://$addr/_fake/calls" | jq '[.[]|select(.Operation=="authorize" or .Operation=="exchange" or .Operation=="refresh" or .Operation=="tokens_create")]') || die "read setup automation baseline"
for mode in scripted json dry-run remove; do
  flags=(); case $mode in json) flags=(--json);; dry-run) flags=(--dry-run);; remove) flags=(--remove --dry-run);; esac
  listen=(); if [ "$mode" != remove ]; then listen=(--listen "$ip:7710"); fi
  "$CF_CLI_BIN" setup -e "$ENVN" "${listen[@]}" --manifest-dir "$work/manifest" --config "$setup_cfg" "${flags[@]}" >"$work/setup-$mode.out" 2>"$work/setup-$mode.err" </dev/null
  code=$?; expect_code "$mode setup keeps noninteractive behavior" 0 "$code" "setup did not complete"
done
cat >"$work/setup-redirected.json" <<'JSON'
[{"expect_exit":0},{"snapshot":"complete"}]
JSON
cat >"$work/redirected-setup" <<SH
#!/bin/sh
exec "$CF_CLI_BIN" setup -e "$ENVN" --listen "$ip:7710" --manifest-dir "$work/manifest" --config "$setup_cfg" >"$work/setup-redirected.out"
SH
chmod 700 "$work/redirected-setup" || die "prepare redirected setup wrapper"
CI= "$TUI_BIN" --command "$work/redirected-setup" --size 300x100 --script "$work/setup-redirected.json" --out "$work/setup-redirected" --timeout 180s >"$work/setup-redirected-driver.log" 2>&1 || setup_failure redirected
d exec "$server" touch /run/cf139-fail-once || die "prepare single activation failure"
mkdir -p "$work/setup-failed-manifest" || die "create failed activation manifest directory"
sed "s/^network:.*/network: $PROJECT-$ENVN-setup-failed/" "$work/$ENVN-later/kedgr.yml" >"$work/setup-failed-manifest/kedgr.yml" || die "prepare failed activation manifest"
"$CF_CLI_BIN" setup -e "$ENVN-setup-failed" --host "ops@$server" --listen "$ip:7710" --manifest-dir "$work/setup-failed-manifest" --config "$setup_cfg" >"$work/setup-failed.out" 2>"$work/setup-failed.err" </dev/null
code=$?; expect_code "failed activation never signs in" 1 "$code" "setup did not report activation failure"
grep -Eq 'failed.*service|service.*failed' "$work/setup-failed.out" || die "fixture did not fail at activation"
calls_after=$(curl_local -f "http://$addr/_fake/calls" | jq '[.[]|select(.Operation=="authorize" or .Operation=="exchange" or .Operation=="refresh" or .Operation=="tokens_create")]') || die "read setup automation calls"
[ "$calls_before" = "$calls_after" ] || die "setup automation authorized or provisioned"
count=$(wc -l <"$work/browser.events") || die "read automation browser events"
[ "$count" -eq 2 ] || die "setup automation opened a browser"
pass "scripted, JSON, redirected, dry-run, remove and failed activation never authorize"
d logs "$server" >"$LOG/cloudflare-setup-ssh-fixture.log" 2>&1 || die "read setup SSH fixture log"
if ! python3 - "$LOG" "$work/token" "$work" <<'PY'
import pathlib, re, sys
token = pathlib.Path(sys.argv[2]).read_bytes().strip()
pattern = re.compile(rb"fake-(?:access|refresh|code|child)-[0-9a-f]{32}")
paths = list(pathlib.Path(sys.argv[1]).rglob("*"))
paths += [path for path in pathlib.Path(sys.argv[3]).rglob("*") if path.suffix in (".txt", ".out", ".err", ".log")]
for path in paths:
    if path.is_file():
        data = path.read_bytes()
        if token in data or pattern.search(data):
            sys.exit(1)
PY
then die "Cloudflare credential appeared in captured output"; fi
pass "guide and SSH fixture artifacts contain no Cloudflare credential sentinels"
finish
