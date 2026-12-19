#!/bin/bash
# Verify Cloudflare PKCE login, callback validation, browser fallback, and interrupt cleanup.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"

work=$(mktemp -d "$RUN/cf-login.XXXXXX") || exit 1
empty="$work/empty"
nobrowser="$work/nobrowser"
mkdir -p "$empty" "$nobrowser" || exit 1
token_file="$work/token"
cf_pid="$RUN/fakecloudflare-131.pid"
cf_log="$LOG/fakecloudflare-131.log"
client_id="000000000000000000000000000000a1"
login_pid=""
holder_pid=""
fake_started=""

die() { fail "$1" "${2:-}"; finish; }

cleanup() {
  if [ -n "$login_pid" ] && kill -0 "$login_pid" 2>/dev/null; then
    kill -TERM "$login_pid" 2>/dev/null || :
    wait "$login_pid" 2>/dev/null || :
  fi
  if [ -n "$holder_pid" ] && kill -0 "$holder_pid" 2>/dev/null; then
    kill -TERM "$holder_pid" 2>/dev/null || :
    wait "$holder_pid" 2>/dev/null || :
  fi
  if [ -n "$fake_started" ]; then
    stop_proc "$cf_pid" "$CF_BIN" || :
  fi
  rm -rf "$work"
}
trap cleanup EXIT

(umask 077; openssl rand -hex 32 >"$token_file") || die "create fake token file"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "acct-131" -token-file "$token_file" -zones example.com
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "fake Cloudflare serving line" grep -Eq "$serving" "$cf_log" || die "start fake Cloudflare"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
[ -n "$addr" ] || die "read fake Cloudflare address"

cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure OAuth runtime"
export KEDGR_CONFIG="$work/missing-config.json"
unset CI

configure_fake_oauth() {
  local cb=$1
  local payload
  payload=$(jq -cn --arg cid "$client_id" --arg cb "$cb" '{
    client_id: $cid,
    grant_id: "grant-131",
    redirect_uri: $cb,
    scopes: ["account-settings.read", "zone.read", "account-api-tokens.write", "argotunnel.write", "dns.write", "offline_access"],
    accounts: ["acct-131"],
    expires_in: 3600
  }') || return 1
  curl_local -f -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/oauth" >/dev/null
}

reset_calls() {
  curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null
}

count_exchanges() {
  curl_local -f "http://$addr/_fake/calls" | jq '[.[] | select(.Operation == "exchange")] | length'
}

extract_start_url() {
  grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$1" | sed -n '1p'
}

fetch_location() {
  curl_local -o /dev/null -D - "$1" | tr -d '\r' | sed -En 's/^[Ll]ocation: (.*)$/\1/p' | sed -n '1p'
}

fetch_status() {
  curl_local -o /dev/null -w '%{http_code}' "$1"
}

cd "$empty" || die "enter empty directory"

# 1-3. Run headless login from an empty directory, reopen the start link twice, and complete one exchange.
reset_calls || die "reset fake calls"
"$CF_CLI_BIN" cloudflare login --no-browser --json >"$work/out1" 2>"$work/err1" </dev/null &
login_pid=$!
wait_for "step 1 start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/err1" || die "capture start link"
start_url=$(extract_start_url "$work/err1")
cb_host=${start_url#http://}
cb_host=${cb_host%%/*}
cb_uri="http://$cb_host/oauth/callback"
configure_fake_oauth "$cb_uri" || die "configure fake for step 1"

loc1=$(fetch_location "$start_url") || die "open start link first time"
loc2=$(fetch_location "$start_url") || die "open start link second time"
[ -n "$loc1" ] || die "first start redirect empty"
expect_eq "reopening start link returns same redirect" "$loc1" "$loc2"

cb_url=$(fetch_location "$loc1") || die "follow fake authorize redirect"
[ -n "$cb_url" ] || die "fake authorize redirect empty"
cb_status=$(fetch_status "$cb_url") || die "deliver callback"
expect_eq "valid callback returns HTTP 200" "200" "$cb_status"

wait "$login_pid"
code=$?
login_pid=""
out1=$(cat "$work/out1")
err1=$(cat "$work/err1")
expect_code "headless JSON login succeeds" 0 "$code" "$out1$err1"
if jq -e '.state == "signed_in" and .persistent == true and .storage == "test file store" and (.granted | length == 6) and (.account_count == 1)' <<<"$out1" >/dev/null; then
  pass "JSON result reports saved login and accessible account count"
else
  fail "JSON result reports saved login and accessible account count" "$out1"
fi
expect_not_contains "stdout contains no access token" "$out1" "fake-access-"
expect_not_contains "stdout contains no refresh token" "$out1" "fake-refresh-"
expect_not_contains "stderr contains no access token" "$err1" "fake-access-"
expect_not_contains "stderr contains no refresh token" "$err1" "fake-refresh-"
expect_not_contains "stderr contains no auth code" "$err1" "fake-code-"
exchanges=$(count_exchanges) || die "count exchanges after step 1"
expect_eq "exactly one exchange occurred" "1" "$exchanges"

# 4a. Wrong state and duplicate callback parameters are rejected and do not consume the valid callback.
reset_calls || die "reset calls for step 4a"
"$CF_CLI_BIN" cloudflare login --no-browser >"$work/out2" 2>"$work/err2" </dev/null &
login_pid=$!
wait_for "step 4a start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/err2" || die "capture step 4a start link"
start_url=$(extract_start_url "$work/err2")
cb_host=${start_url#http://}
cb_host=${cb_host%%/*}
cb_uri="http://$cb_host/oauth/callback"
configure_fake_oauth "$cb_uri" || die "configure fake for step 4a"

loc=$(fetch_location "$start_url") || die "fetch step 4a authorize redirect"
real_state=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query).get("state", [""])[0])' "$loc") || die "extract state"
[ -n "$real_state" ] || die "empty state in authorize redirect"

st_wrong=$(fetch_status "$cb_uri?code=badcode&state=wrong-state") || die "send wrong state"
expect_eq "wrong state rejected with HTTP 400" "400" "$st_wrong"
st_dup_code=$(fetch_status "$cb_uri?code=one&code=two&state=$real_state") || die "send duplicate code"
expect_eq "duplicate code rejected with HTTP 400" "400" "$st_dup_code"
st_dup_state=$(fetch_status "$cb_uri?code=one&state=$real_state&state=other") || die "send duplicate state"
expect_eq "duplicate state rejected with HTTP 400" "400" "$st_dup_state"
exchanges=$(count_exchanges) || die "count exchanges before valid callback"
expect_eq "invalid callbacks trigger zero exchanges" "0" "$exchanges"

cb_url=$(fetch_location "$loc") || die "follow valid authorize redirect"
st_ok=$(fetch_status "$cb_url") || die "send valid callback after invalid ones"
expect_eq "valid callback still returns HTTP 200" "200" "$st_ok"
wait "$login_pid"
code=$?
login_pid=""
out2=$(cat "$work/out2")
expect_code "login succeeds after invalid callbacks" 0 "$code" "$out2"
expect_contains "text login reports persistent storage" "$out2" "Session saved in test file store."
exchanges=$(count_exchanges) || die "count exchanges after step 4a"
expect_eq "exactly one exchange after invalid callbacks" "1" "$exchanges"

# 4b. Denial ends with fixed message and zero exchanges.
reset_calls || die "reset calls for step 4b"
"$CF_CLI_BIN" cloudflare login --no-browser >"$work/out3" 2>"$work/err3" </dev/null &
login_pid=$!
wait_for "step 4b start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/err3" || die "capture step 4b start link"
start_url=$(extract_start_url "$work/err3")
cb_host=${start_url#http://}
cb_host=${cb_host%%/*}
cb_uri="http://$cb_host/oauth/callback"

loc=$(fetch_location "$start_url") || die "fetch step 4b authorize redirect"
real_state=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query).get("state", [""])[0])' "$loc") || die "extract denial state"
st_deny=$(fetch_status "$cb_uri?error=access_denied&state=$real_state") || die "send denial callback"
expect_eq "denial callback acknowledged with HTTP 200" "200" "$st_deny"
wait "$login_pid"
code=$?
login_pid=""
err3=$(cat "$work/err3")
expect_code "denial exits 1" 1 "$code" "$err3"
expect_contains "denial message is fixed" "$err3" "Cloudflare authorization was denied"
exchanges=$(count_exchanges) || die "count exchanges after denial"
expect_eq "denial triggers zero exchanges" "0" "$exchanges"

# 4c. Occupied callback port fails cleanly with zero exchanges.
reset_calls || die "reset calls for step 4c"
python3 -c '
import signal, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
s.listen(1)
with open(sys.argv[1], "w") as f:
    f.write(f"127.0.0.1:{s.getsockname()[1]}\n")
signal.pause()
' "$work/held-addr" &
holder_pid=$!
wait_for "port holder ready" test -s "$work/held-addr" || die "start port holder"
held_addr=$(cat "$work/held-addr")
export KEDGR_E2E_CLOUDFLARE_CALLBACK_URL="http://$held_addr/oauth/callback"
out4=$("$CF_CLI_BIN" cloudflare login --no-browser 2>&1 </dev/null)
code=$?
expect_code "occupied port exits 1" 1 "$code" "$out4"
expect_contains "occupied port message is fixed" "$out4" "Cloudflare login callback port is already in use"
exchanges=$(count_exchanges) || die "count exchanges after occupied port"
expect_eq "occupied port triggers zero exchanges" "0" "$exchanges"
kill -TERM "$holder_pid" 2>/dev/null || :
wait "$holder_pid" 2>/dev/null || :
holder_pid=""

# 4d. Browser launch failure in a TTY falls back to the reusable local start link.
reset_calls || die "reset calls for step 4d"
export KEDGR_E2E_CLOUDFLARE_CALLBACK_URL="http://127.0.0.1:0/oauth/callback"
cat >"$nobrowser/xdg-open" <<'SH'
#!/bin/sh
exit 1
SH
chmod +x "$nobrowser/xdg-open"
pty_out=$(PATH="$nobrowser:/usr/bin:/bin" python3 - "$CF_CLI_BIN" "http://$addr" "$client_id" <<'PY'
import json, os, pty, re, select, subprocess, sys, urllib.request

cli_bin, fake_origin, client_id = sys.argv[1], sys.argv[2], sys.argv[3]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(NoRedirect)

def get_location(url):
    try:
        resp = opener.open(url, timeout=10)
        return resp.headers.get("Location", "")
    except urllib.error.HTTPError as e:
        return e.headers.get("Location", "")

master, slave = pty.openpty()
proc = subprocess.Popen(
    [cli_bin, "cloudflare", "login"],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True,
)
os.close(slave)

buf = bytearray()
completed = False
pattern = re.compile(r"http://127\.0\.0\.1:\d+/oauth/start/[A-Za-z0-9_-]+")
while True:
    r, _, _ = select.select([master], [], [], 15)
    if not r:
        proc.kill()
        os.close(master)
        sys.stderr.write("timed out waiting for PTY output\n")
        sys.exit(99)
    try:
        chunk = os.read(master, 4096)
    except OSError:
        break
    if not chunk:
        break
    buf.extend(chunk)
    if not completed:
        text = buf.decode("utf-8", errors="replace")
        m = pattern.search(text)
        if m:
            completed = True
            start_url = m.group(0)
            host_port = start_url.split("://", 1)[1].split("/", 1)[0]
            cfg = json.dumps({
                "client_id": client_id,
                "grant_id": "grant-131-fallback",
                "redirect_uri": f"http://{host_port}/oauth/callback",
                "scopes": ["account-settings.read", "zone.read", "account-api-tokens.write", "argotunnel.write", "dns.write", "offline_access"],
                "accounts": ["acct-131"],
                "expires_in": 3600,
            }).encode()
            req = urllib.request.Request(f"{fake_origin}/_fake/oauth", data=cfg, headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=10).read()
            auth_loc = get_location(start_url)
            cb_loc = get_location(auth_loc)
            urllib.request.urlopen(cb_loc, timeout=10).read()

os.close(master)
rc = proc.wait(timeout=15)
sys.stdout.write(buf.decode("utf-8", errors="replace"))
sys.exit(rc)
PY
)
code=$?
expect_code "browser launch failure still completes via start link" 0 "$code" "$pty_out"
expect_contains "browser launch failure reports fallback" "$pty_out" "Could not open your browser automatically"
expect_contains "browser fallback login authenticates" "$pty_out" "Authenticated with Cloudflare."
exchanges=$(count_exchanges) || die "count exchanges after launch failure"
expect_eq "launch failure fallback triggers one exchange" "1" "$exchanges"

# 5. Interrupt a waiting login: exit 130 and immediate ability to bind the same address again.
reset_calls || die "reset calls for step 5"
free_addr=$(python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(f"127.0.0.1:{s.getsockname()[1]}")
s.close()
') || die "allocate free port for interrupt check"
export KEDGR_E2E_CLOUDFLARE_CALLBACK_URL="http://$free_addr/oauth/callback"
"$CF_CLI_BIN" cloudflare login --no-browser >"$work/out5" 2>"$work/err5" </dev/null &
login_pid=$!
wait_for "step 5 start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/err5" || die "capture step 5 start link"
kill -INT "$login_pid" || die "send SIGINT to waiting login"
wait "$login_pid"
code=$?
login_pid=""
err5=$(cat "$work/err5")
expect_code "interrupted login exits 130" 130 "$code" "$err5"
if python3 -c '
import socket, sys
host, port = sys.argv[1].split(":")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind((host, int(port)))
s.close()
' "$free_addr"; then
  pass "callback address is immediately free after interrupt"
else
  fail "callback address is immediately free after interrupt" "$free_addr remained bound"
fi
exchanges=$(count_exchanges) || die "count exchanges after interrupt"
expect_eq "interrupted login triggers zero exchanges" "0" "$exchanges"

# Discovery failure leaves a successful saved login intact and its count unknown.
export KEDGR_E2E_CLOUDFLARE_CALLBACK_URL="http://127.0.0.1:0/oauth/callback"
curl_local -f -X POST -H 'Content-Type: application/json' -d '{"operation":"accounts_list","phase":"before","mode":"status","status":503}' "http://$addr/_fake/faults" >/dev/null || die "inject login discovery outage"
"$CF_CLI_BIN" cloudflare login --no-browser --json >"$work/out-unavailable" 2>"$work/err-unavailable" </dev/null &
login_pid=$!
wait_for "login discovery outage start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/' "$work/err-unavailable" || die "capture outage login start link"
start_url=$(extract_start_url "$work/err-unavailable")
cb_host=${start_url#http://}; cb_host=${cb_host%%/*}
configure_fake_oauth "http://$cb_host/oauth/callback" || die "configure outage login"
loc=$(fetch_location "$start_url") || die "open outage start link"
cb_url=$(fetch_location "$loc") || die "authorize outage login"
curl_local -f "$cb_url" >/dev/null || die "complete outage callback"
wait "$login_pid"; code=$?; login_pid=""
expect_code "login succeeds despite discovery outage" 0 "$code" "$(cat "$work/out-unavailable")"
if jq -e '.state=="signed_in" and .persistent and .account_count==null' "$work/out-unavailable" >/dev/null; then pass "unavailable discovery leaves account count unknown"; else fail "unavailable discovery leaves account count unknown"; fi
expect_contains "login explains unavailable discovery" "$(cat "$work/err-unavailable")" "account discovery is unavailable"
saved=$("$CF_CLI_BIN" cloudflare status --json 2>"$work/saved-err"); code=$?
expect_code "login remains saved after discovery outage" 0 "$code" "$saved"
if jq -e '.state=="signed_in" and .persistent' <<<"$saved" >/dev/null; then pass "discovery outage did not erase saved login"; else fail "discovery outage did not erase saved login" "$saved"; fi

finish
