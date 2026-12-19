#!/bin/bash
# Verify automatic Cloudflare policy calculation, manual guide parity, DNS-off
# cleanup retention, and silent OAuth refresh during connect --dry-run.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
umask 077

work=$(mktemp -d "$RUN/cf-policy.XXXXXX") || exit 1
checkout="$work/checkout"
empty="$work/empty"
mkdir -p "$checkout/.kedgr" "$empty" || exit 1
cf_pid="$RUN/fakecloudflare-134.pid"
cf_log="$LOG/fakecloudflare-134.log"
client_id="000000000000000000000000000000a1"
account="acct-134"
login_pid=""
fake_started=""
state_moved=""

die() { fail "$1" "${2:-}"; finish; }

cleanup() {
  local code=$?
  rm -f "$LOG/tui-cf-guide-134/script.json"
  if [ -n "$login_pid" ] && kill -0 "$login_pid" 2>/dev/null; then
    kill -TERM "$login_pid" 2>/dev/null || :
    wait "$login_pid" 2>/dev/null || :
  fi
  if [ -n "$state_moved" ] && [ -d "$RUN/state.live" ]; then
    stop_agent >/dev/null 2>&1 || :
    rm -rf "$RUN/state"
    mv "$RUN/state.live" "$RUN/state" || :
    start_agent >/dev/null 2>&1 || :
  fi
  if [ -n "$fake_started" ]; then
    stop_proc "$cf_pid" "$CF_BIN" || :
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT

(umask 077; openssl rand -hex 32 >"$work/token") || die "create fake token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$account" -token-file "$work/token" -zones unused.test
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "policy fake ready" grep -Eq "$serving" "$cf_log" || die "start policy fake"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
[ -n "$addr" ] || die "read policy fake address"

cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure policy runtime"
cp "$RUN/admin.json" "$work/config.json" || die "copy admin config"

# 1. Configure image and Compose hostnames in two zones and serve shuffled,
#    homonymous account and zone permission groups plus a token-management group.
cat <<YML >"$checkout/.kedgr/kedgr.yml"
project: $PROJECT
network: $NETWORK
ingress:
  cloudflare:
    account_id: $account
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $PROJECT-$ENVN-policy
    image: cloudflare/cloudflared:2026.11.0
apps:
  api:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        hostnames:
          - api.example.com
YML
cat <<YML >"$checkout/.kedgr/kedgr.$ENVN.yml"
apps:
  storefront:
    kind: compose
    file: compose.yml
    hostnames:
      - {hostname: www.shop.test, service: web, port: 80}
YML

out=$("$CF_CLI_BIN" context link --config "$work/config.json" --manifest-dir "$checkout" 2>&1); code=$?
expect_code "link policy checkout" 0 "$code" "$out"

# Complete headless OAuth login with shuffled homonymous permission groups.
"$CF_CLI_BIN" cloudflare login --permissions dns --no-browser --json >"$work/login.out" 2>"$work/login.err" </dev/null &
login_pid=$!
wait_for "policy login start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/' "$work/login.err" || die "capture login start link"
start=$(grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/login.err" | sed -n '1p')
cb_host=${start#http://}; cb_host=${cb_host%%/*}
payload=$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg acct "$account" '{
  client_id: $cid,
  grant_id: "grant-134",
  redirect_uri: $cb,
  scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
  accounts: [$acct],
  account_fixtures: [{id: $acct, name: "Policy account"}],
  zone_fixtures: [{account_id: $acct, name: "example.com"}, {account_id: $acct, name: "shop.test"}],
  permission_group_fixtures: [{
    account_id: $acct,
    groups: [
      {id: "10000000000000000000000000000005", name: "Access: Apps and Policies Write", scopes: ["com.cloudflare.api.account.zone"]},
      {id: "10000000000000000000000000000099", name: "Account API Tokens Write", scopes: ["com.cloudflare.api.account"]},
      {id: "10000000000000000000000000000003", name: "Zone Read", scopes: ["com.cloudflare.api.account.zone"]},
      {id: "10000000000000000000000000000001", name: "Cloudflare Tunnel Write", scopes: ["com.cloudflare.api.account"]},
      {id: "10000000000000000000000000000004", name: "Access: Apps and Policies Write", scopes: ["com.cloudflare.api.account"]},
      {id: "10000000000000000000000000000002", name: "DNS Write", scopes: ["com.cloudflare.api.account.zone"]}
    ]
  }]
}') || die "build policy fixtures"
curl_local -f -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/oauth" >/dev/null || die "seed policy fixtures"
location() { curl_local -o /dev/null -D - "$1" | tr -d '\r' | sed -En 's/^[Ll]ocation: (.*)$/\1/p' | sed -n '1p'; }
authorize=$(location "$start") || die "open policy start link"
callback=$(location "$authorize") || die "authorize policy login"
curl_local -f "$callback" >/dev/null || die "complete policy callback"
wait "$login_pid"; code=$?; login_pid=""
expect_code "policy login succeeds" 0 "$code" "$(cat "$work/login.out")"

# 2. Drive the existing manual guide and verify its unchanged creation link.
out=$(drive cf-guide-134 "$BIN secret set -e $ENVN --config $work/config.json --manifest-dir $checkout/.kedgr" <<JSON
[
 {"wait_text":"Enter an existing API token", "timeout":"30s"},
 {"type":"2"}, {"keys":["enter"]},
 {"wait_text":"Value of CF_TOKEN (hidden", "timeout":"30s"},
 {"snapshot":"manual-link"},
 {"keys":["ctrl+c"]},
 {"expect_exit":130}
]
JSON
); code=$?
rm -f "$LOG/tui-cf-guide-134/script.json"
expect_code "manual guide printed link" 0 "$code" "$out"
python3 - "$LOG/tui-cf-guide-134/out/manual-link.txt" <<'PY' || die "verify manual guide link entries"
import json, re, sys, urllib.parse
text = open(sys.argv[1], "r", encoding="utf-8").read()
lines = [line.strip() for line in text.splitlines()]
start = next((i for i, l in enumerate(lines) if "https://dash.cloudflare.com/?to=/:account/api-tokens" in l), -1)
assert start >= 0, f"missing Cloudflare link in snapshot:\n{text}"
url_parts = []
for l in lines[start:]:
    if not l or l.startswith("Value of "):
        break
    url_parts.append(l)
joined = "".join(url_parts)
m = re.search(r"https://dash\.cloudflare\.com/\?to=/:account/api-tokens\S+", joined)
assert m, f"could not extract URL from {joined!r}"
u = urllib.parse.urlparse(m.group(0))
qs = urllib.parse.parse_qs(u.query)
entries = json.loads(qs["permissionGroupKeys"][0])
keys = [(e["key"], e["type"]) for e in entries]
want = [("c07321b023e944ff818fec44d8203567", "edit"), ("dns", "edit")]
assert keys == want, f"got {keys}, want {want}"
PY
pass "manual guide creation link keeps exact Tunnel + DNS entries without Zone Read"

# 3. Run cloudflare connect --dry-run and inspect exact policy with both zones and Zone Read.
cd "$empty" || die "enter empty directory"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$work/config.json" --dry-run --json 2>"$work/preview1.err"); code=$?
expect_code "initial connect --dry-run succeeds" 0 "$code" "$out$(cat "$work/preview1.err")"
z_example=$(jq -er '.matched_zones[] | select(.name == "example.com") | .id' <<<"$out") || die "read example.com zone ID"
z_shop=$(jq -er '.matched_zones[] | select(.name == "shop.test") | .id' <<<"$out") || die "read shop.test zone ID"
if jq -e --arg p "$PROJECT" --arg e "$ENVN" --arg a "$account" --arg ze "$z_example" --arg zs "$z_shop" '
  .target_project == $p and .target_environment == $e and
  .cloudflare_account.id == $a and
  .hostnames == ["api.example.com", "www.shop.test"] and
  .credential_policy.account_id == $a and
  (.credential_policy.policies | length == 3) and
  any(.credential_policy.policies[]; .resource == ("com.cloudflare.api.account." + $a) and .group_ids == ["10000000000000000000000000000001"]) and
  any(.credential_policy.policies[]; .resource == ("com.cloudflare.api.account.zone." + $ze) and .group_ids == ["10000000000000000000000000000002", "10000000000000000000000000000003"]) and
  any(.credential_policy.policies[]; .resource == ("com.cloudflare.api.account.zone." + $zs) and .group_ids == ["10000000000000000000000000000002", "10000000000000000000000000000003"]) and
  (all(.credential_policy.policies[].group_ids[]; . != "10000000000000000000000000000099"))
' <<<"$out" >/dev/null; then
  pass "connect --dry-run calculates exact two-zone policy with provisioned Zone Read and excludes token management"
else
  fail "connect --dry-run policy check" "$out"
fi

# 4. Disable DNS in the selected overlay: verify no unnecessary zone permissions.
cat <<YML >"$checkout/.kedgr/kedgr.$ENVN.yml"
ingress:
  cloudflare:
    dns: false
apps:
  storefront:
    kind: compose
    file: compose.yml
    hostnames:
      - {hostname: www.shop.test, service: web, port: 80}
YML
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$work/config.json" --dry-run --json 2>"$work/preview2.err"); code=$?
expect_code "DNS-off dry-run succeeds" 0 "$code" "$out$(cat "$work/preview2.err")"
if jq -e --arg a "$account" '
  (.credential_policy.policies | length == 1) and
  .credential_policy.policies[0].resource == ("com.cloudflare.api.account." + $a) and
  .credential_policy.policies[0].group_ids == ["10000000000000000000000000000001"]
' <<<"$out" >/dev/null; then
  pass "DNS-off overlay without cleanup dependencies omits all zone permissions"
else
  fail "DNS-off overlay without cleanup dependencies" "$out"
fi

# Add a persisted cleanup dependency in isolated state and verify temporary rights remain visible.
stop_agent || die "stop agent before seeding cleanup dependency"
cp -a "$RUN/state" "$RUN/state.live" || die "backup live state"
state_moved=1
python3 - "$RUN/state/state.db" "$ENVN" "$z_shop" <<'PY' || die "seed persisted cleanup route"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute(
    "INSERT OR REPLACE INTO ingress_routes (environment, hostname, app, role, service, zone_id, dns_record_id, route_created, dns_created, dns_prior_comment) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, '')",
    (sys.argv[2], "www.shop.test", "storefront", "web", "svc-storefront", sys.argv[3], "rec-cleanup-134"),
)
con.commit()
con.close()
PY
start_agent >/dev/null || die "restart agent with cleanup dependency"

out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$work/config.json" --dry-run --json 2>"$work/preview3.err"); code=$?
expect_code "DNS-off dry-run with persisted cleanup dependency succeeds" 0 "$code" "$out$(cat "$work/preview3.err")"
if jq -e --arg a "$account" --arg zs "$z_shop" '
  (.credential_policy.policies | length == 2) and
  any(.credential_policy.policies[]; .resource == ("com.cloudflare.api.account.zone." + $zs) and .group_ids == ["10000000000000000000000000000002", "10000000000000000000000000000003"]) and
  any(.retained_permissions[]; contains($zs))
' <<<"$out" >/dev/null; then
  pass "persisted cleanup dependency retains temporary zone permissions while DNS is off"
else
  fail "persisted cleanup dependency retention" "$out"
fi

# 5. Expire the OAuth access token, repeat preview, observe one refresh, no browser, zero mutations.
python3 - "$KEDGR_E2E_CLOUDFLARE_STATE_DIR" <<'PY' || die "expire test OAuth access token"
import json, os, sys, time
root = sys.argv[1]
found = 0
for dirpath, _, filenames in os.walk(root):
    for fn in filenames:
        p = os.path.join(dirpath, fn)
        try:
            raw = open(p, "r", encoding="utf-8").read()
            doc = json.loads(raw)
        except Exception:
            continue
        if isinstance(doc, dict) and "e" in doc and "a" in doc and "r" in doc:
            doc["i"] = int(time.time()) - 7200
            doc["e"] = int(time.time()) - 3600
            doc["a"] = "expired-e2e-access"
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            found += 1
assert found == 1, f"expected 1 stored session file, updated {found}"
PY
before_manifest=$(sha256sum "$checkout/.kedgr/kedgr.yml" "$checkout/.kedgr/kedgr.$ENVN.yml") || die "hash manifests"
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset fake calls"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$work/config.json" --dry-run --json 2>"$work/preview4.err"); code=$?
expect_code "expired-session dry-run refreshes and succeeds" 0 "$code" "$out$(cat "$work/preview4.err")"
after_manifest=$(sha256sum "$checkout/.kedgr/kedgr.yml" "$checkout/.kedgr/kedgr.$ENVN.yml") || die "rehash manifests"
expect_eq "manifest files remain byte-identical after dry-run" "$before_manifest" "$after_manifest"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read fake calls"
if jq -e '
  ([.[] | select(.Operation == "refresh")] | length == 1) and
  ([.[] | select(.Operation == "authorize" or .Operation == "exchange" or .Operation == "tokens_create" or .Operation == "tokens_delete")] | length == 0)
' <<<"$calls" >/dev/null; then
  pass "expired-session dry-run performed exactly one refresh with zero browser or provider mutations"
else
  fail "expired-session dry-run calls" "$calls"
fi

finish
