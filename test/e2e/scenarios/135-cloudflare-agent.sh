#!/bin/bash
# 135-cloudflare-agent exercises the agent-side managed Cloudflare credential
# status route, strict dry-run and approval replay, deleted-candidate and stale
# revision refusals, restart, key rotation, state-backup/restore, workload/ordinary
# secret refusals, both redaction collectors, and restricted-zone ingress and
# destroy previews.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

nonce=$(openssl rand -hex 6)
owner="$FIXTURE_ID.$nonce"
account="acct-$nonce"
client_id="kedgr-e2e-client-$nonce"
service="$PROJECT-$ENVN-web-main"
connector="$PROJECT-$ENVN-ingress-connector"
repo="$REG/$PROJECT-$ENVN-cfagent-$nonce/cloudflared"
tag="$repo:fake"
work=$(mktemp -d "$RUN/cf-agent.XXXXXX")
manual_file="$work/manual-token"
cf_pid="$RUN/fakecloudflare-135.pid"
cf_log="$LOG/fakecloudflare-135.log"
URL="http://$AGENT_LISTEN/v1/projects/$PROJECT/environments/$ENVN"
fake_started=
agent_changed=
state_moved=
web_deployed=
ingress_applied=
image_imported=

die() { fail "$1" "${2:-}"; finish; }

connector_tasks_gone() {
  local inventory
  inventory=$(container_image_inventory) &&
    jq -e --arg image "$1" 'all(.[]; .ImageID != $image)' <<<"$inventory" >/dev/null
}

cleanup() {
  local code=$? out image
  if [ -n "$state_moved" ] && [ -d "$RUN/state.live" ]; then
    stop_agent || true
    rm -rf "$RUN/state"
    mv "$RUN/state.live" "$RUN/state" || true
  fi
  if [ -n "$ingress_applied" ]; then
    base_manifest | write_manifest || true
    adm ingress apply --manifest-dir "$MAN" >/dev/null 2>&1 || true
  fi
  if [ -n "$web_deployed" ]; then
    adm remove web >/dev/null 2>&1 || true
  fi
  if [ -n "$fake_started" ]; then
    stop_proc "$cf_pid" "$CF_BIN" || true
  fi
  if [ -n "$agent_changed" ]; then
    stop_agent || true
    write_agent_config || true
    start_agent >/dev/null 2>&1 || true
  fi
  if [ -n "$image_imported" ]; then
    if out=$(d image inspect "$tag" 2>/dev/null) &&
       image=$(jq -er --arg owner "$owner" '.[0] | select(.Config.Labels["kedgr.e2e.cfagent"] == $owner) | .Id' <<<"$out" 2>/dev/null); then
      if wait_for 'connector task containers removed' connector_tasks_gone "$image"; then
        d image rm "$tag" >/dev/null 2>&1 || true
      fi
    fi
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT

# Helper: call the agent HTTP API with a private request file (optional) and write response to $work/resp.json.
api_call() {
  local token=$1 method=$2 path=$3 body_file=${4:-}
  if [ -n "$body_file" ]; then
    curl_local -o "$work/resp.json" -w '%{http_code}' -X "$method" \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      --data-binary "@$body_file" "$URL/$path"
  else
    curl_local -o "$work/resp.json" -w '%{http_code}' -X "$method" \
      -H "Authorization: Bearer $token" "$URL/$path"
  fi
}

# 1. Start fake Cloudflare (with an authorized zone example.com and an unauthorized zone unauth.example),
#    seed a manual secret, downgrade isolated state to preceding schema v34, configure validated loopback
#    cloudflare_api_url + protected environment, and restart the ordinary agent.
openssl rand -hex 24 > "$manual_file"
manual_secret=$(cat "$manual_file")
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$account" -token-file "$manual_file" -zones example.com,unauth.example
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for 'fake Cloudflare serving line' grep -Eq "$serving" "$cf_log" || die 'start fake Cloudflare'
addr=$(sed -En "s/$serving/\1/p" "$cf_log")
pass "fake Cloudflare listening on $addr"

out=$(adm secret set CF_TOKEN < "$manual_file" 2>&1); code=$?
expect_code "seed manual CF_TOKEN" 0 "$code" "$out"

# Deploy web once while CF_TOKEN is still a manual secret so web's release history names CF_TOKEN,
# exercising historical agent log redaction after CF_TOKEN transitions to managed.
refuse_existing_fixture_name service "$service" || die "reserve web service"
cat <<YML | write_manifest
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    env:
      secret: [CF_TOKEN]
    roles:
      main:
        port: 80
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
web_deployed=1
out=$(adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy web v1 while CF_TOKEN is still manual" 0 "$code" "$out"

stop_agent || die "stop agent before schema v34 setup"
python3 - "$RUN/state/state.db" <<'PY' || die "downgrade isolated state to schema v34"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
con.execute("DROP TABLE IF EXISTS cloudflare_credentials")
con.execute("PRAGMA user_version = 34")
con.commit()
v = con.execute("PRAGMA user_version").fetchone()[0]
con.close()
assert v == 34, f"expected user_version 34, got {v}"
PY
pass "isolated state prepared at preceding schema v34 with manual CF_TOKEN"

agent_changed=1
jq --arg url "http://$addr/client/v4" --arg p "$PROJECT" --arg e "$ENVN" \
  '.cloudflare_api_url = $url | .environments |= map(if .project == $p and .environment == $e then .protected = true else . end)' \
  "$RUN/agent.json" > "$RUN/agent.json.new" || die "update agent.json"
chmod 600 "$RUN/agent.json.new"
mv -f "$RUN/agent.json.new" "$RUN/agent.json"
start_agent >/dev/null 2>&1 || die "start ordinary agent on v34 state"

expected_schema=$(current_schema_version) || die "read current schema version"
migrated_ver=$(python3 - "$RUN/state/state.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
v = con.execute("PRAGMA user_version").fetchone()[0]
con.close()
print(v)
PY
) || die "read migrated schema version"
expect_eq "agent migrated isolated state to schema v$expected_schema" "$expected_schema" "$migrated_ver"

# 2. Query GET cloudflare/credential with read, deploy and admin tokens. Only admin succeeds; original secret stays manual.
read_token=$(api_token cf-read --scope read) || die "create read token"
deploy_token=$(api_token cf-deploy --scope deploy) || die "create deploy token"

status=$(api_call "$read_token" GET "cloudflare/credential?name=CF_TOKEN")
expect_eq "read token refused on cloudflare/credential" 403 "$status"
expect_not_contains "read refusal contains no manual secret" "$(cat "$work/resp.json")" "$manual_secret"

status=$(api_call "$deploy_token" GET "cloudflare/credential?name=CF_TOKEN")
expect_eq "deploy token refused on cloudflare/credential" 403 "$status"
expect_not_contains "deploy refusal contains no manual secret" "$(cat "$work/resp.json")" "$manual_secret"

status=$(api_call "$KEDGR_ADMIN_TOKEN" GET "cloudflare/credential?name=CF_TOKEN")
expect_eq "admin token succeeds on cloudflare/credential" 200 "$status"
expect_not_contains "manual status contains no manual secret" "$(cat "$work/resp.json")" "$manual_secret"
if jq -e --arg p "$PROJECT" --arg e "$ENVN" \
  '.project == $p and .environment == $e and .mode == "manual" and .secret_name == "CF_TOKEN" and .revision == 0 and .current == null and .previous == null' \
  "$work/resp.json" >/dev/null; then
  pass "original secret remains external (manual mode, revision 0)"
else
  fail "original secret remains external" "$(cat "$work/resp.json")"
fi

# Helper: authorize against fakecloudflare OAuth and mint synthetic child tokens restricted to example.com only.
python3 - "$addr" "$account" "$client_id" "$work" <<'PY' || die "mint synthetic child tokens via fakecloudflare OAuth"
import base64, hashlib, json, os, sys, urllib.parse, urllib.request

addr, account, client_id, work = sys.argv[1:5]
base = f"http://{addr}"
scopes = [
    "account-settings.read",
    "zone.read",
    "account-api-tokens.write",
    "argotunnel.write",
    "dns.write",
    "offline_access",
]
redirect_uri = "http://127.0.0.1:43210/callback"

def req(method, path, data=None, headers=None, follow=True):
    hdrs = headers or {}
    if isinstance(data, (dict, list)):
        data = json.dumps(data).encode()
        hdrs.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({})) if follow else urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    try:
        with opener.open(r, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()

st, _, body = req("POST", "/_fake/oauth", {
    "client_id": client_id,
    "redirect_uri": redirect_uri,
    "grant_id": "grant-e2e-1",
    "scopes": scopes,
    "accounts": [account],
})
assert st == 200, f"configure oauth failed: {st} {body}"

verifier = "e2e-pkce-verifier-" + "x" * 40
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
q = urllib.parse.urlencode({
    "client_id": client_id,
    "response_type": "code",
    "redirect_uri": redirect_uri,
    "scope": " ".join(scopes),
    "state": "e2e-state",
    "code_challenge_method": "S256",
    "code_challenge": challenge,
})
st, hdrs, _ = req("GET", "/oauth2/auth?" + q, follow=False)
assert st == 302, f"authorize status {st}"
code = urllib.parse.parse_qs(urllib.parse.urlparse(hdrs["Location"]).query)["code"][0]

form = urllib.parse.urlencode({
    "grant_type": "authorization_code",
    "client_id": client_id,
    "redirect_uri": redirect_uri,
    "code": code,
    "code_verifier": verifier,
}).encode()
st, _, body = req("POST", "/oauth2/token", data=form, headers={"Content-Type": "application/x-www-form-urlencoded"})
assert st == 200, f"token exchange failed: {st} {body}"
oauth_access = json.loads(body)["access_token"]
with open(os.path.join(work, "oauth.token"), "w") as f:
    f.write(oauth_access)

auth_hdr = {"Authorization": "Bearer " + oauth_access}
st, _, body = req("GET", f"/client/v4/accounts/{account}/tokens/permission_groups", headers=auth_hdr)
assert st == 200, f"permission_groups failed: {st} {body}"
groups = json.loads(body)["result"]
def find_group(name, scope):
    matches = [g["id"] for g in groups if g["name"] == name and scope in g.get("scopes", [])]
    assert len(matches) == 1, f"{name}/{scope}: {matches}"
    return matches[0]
g_tunnel = find_group("Cloudflare Tunnel Write", "com.cloudflare.api.account")
g_dns = find_group("DNS Write", "com.cloudflare.api.account.zone")
g_zone = find_group("Zone Read", "com.cloudflare.api.account.zone")

st, _, body = req("GET", f"/client/v4/zones?account.id={account}", headers=auth_hdr)
assert st == 200, f"zones failed: {st} {body}"
zones = json.loads(body)["result"]
zone_id = [z["id"] for z in zones if z["name"] == "example.com"][0]

def mint_child(tag, name, expected_rev, attempt_id, dry_run=False):
    st, _, body = req("POST", f"/client/v4/accounts/{account}/tokens", data={
        "name": name,
        "expires_on": "2027-06-01T00:00:00Z",
        "policies": [
            {
                "effect": "allow",
                "resources": {f"com.cloudflare.api.account.{account}": "*"},
                "permission_groups": [{"id": g_tunnel}],
            },
            {
                "effect": "allow",
                "resources": {f"com.cloudflare.api.account.zone.{zone_id}": "*"},
                "permission_groups": [{"id": g_dns}, {"id": g_zone}],
            },
        ],
    }, headers=auth_hdr)
    assert st == 200, f"create token {tag} failed: {st} {body}"
    res = json.loads(body)["result"]
    tok_id = res["id"]
    tok_val = res["value"]
    meta = {
        "id": tok_id,
        "name": res["name"],
        "account_id": account,
        "client_id": client_id,
        "zone_ids": [zone_id],
        "policy": {
            "account_id": account,
            "policies": [
                {"resource": f"com.cloudflare.api.account.{account}", "group_ids": [g_tunnel]},
                {"resource": f"com.cloudflare.api.account.zone.{zone_id}", "group_ids": sorted([g_dns, g_zone])},
            ],
        },
        "expires_at": "2027-06-01T00:00:00Z",
        "created_at": res["issued_on"],
    }
    payload = {
        "name": "CF_TOKEN",
        "value": tok_val,
        "cloudflare": {
            "action": "install",
            "expected_revision": expected_rev,
            "attempt_id": attempt_id,
            "candidate": meta,
        },
    }
    with open(os.path.join(work, f"{tag}.id"), "w") as f:
        f.write(tok_id)
    with open(os.path.join(work, f"{tag}.secret"), "w") as f:
        f.write(tok_val)
    with open(os.path.join(work, f"{tag}.json"), "w") as f:
        json.dump(payload, f)
    if dry_run:
        dry_payload = dict(payload, dry_run=True)
        with open(os.path.join(work, f"{tag}-dry.json"), "w") as f:
            json.dump(dry_payload, f)

mint_child("child1", "kedgr-e2e-child-1", 0, "att-e2e-1", dry_run=True)
mint_child("child2", "kedgr-e2e-child-2", 1, "att-e2e-2")
mint_child("child3", "kedgr-e2e-child-3", 0, "att-e2e-stale")
PY

child1_id=$(cat "$work/child1.id")
child1_secret=$(cat "$work/child1.secret")
child2_id=$(cat "$work/child2.id")
child2_secret=$(cat "$work/child2.secret")
child3_secret=$(cat "$work/child3.secret")
oauth_access=$(cat "$work/oauth.token")

# 3. Submit synthetic managed dry run through POST secrets using private request file.
status=$(api_call "$KEDGR_ADMIN_TOKEN" POST "secrets" "$work/child1-dry.json")
expect_eq "managed dry run returns 200" 200 "$status"
expect_not_contains "dry run contains no candidate value" "$(cat "$work/resp.json")" "$child1_secret"
expect_not_contains "dry run contains no manual value" "$(cat "$work/resp.json")" "$manual_secret"
if jq -e --arg id "$child1_id" --arg acct "$account" \
  '.action == "secret set" and .name == "CF_TOKEN" and .exists == true and
   .cloudflare.action == "install" and .cloudflare.expected_revision == 0 and
   .cloudflare.account_id == $acct and .cloudflare.candidate.id == $id and
   .cloudflare.policy_diff.changed == true' "$work/resp.json" >/dev/null; then
  pass "managed dry run returns typed non-secret plan"
else
  fail "managed dry run plan mismatch" "$(cat "$work/resp.json")"
fi

# 4. Submit the same installation with a protected agent token -> 202 held approval, active credential unchanged, zero provider DELETEs.
make_ciadmin || die "make agent admin token"
status=$(api_call "$KEDGR_CIADMIN_TOKEN" POST "secrets" "$work/child1.json")
expect_eq "protected agent install is held with 202" 202 "$status"
expect_not_contains "held response contains no candidate value" "$(cat "$work/resp.json")" "$child1_secret"
approval_id=$(jq -er '.approval_id' "$work/resp.json") || die "read held approval ID" "$(cat "$work/resp.json")"
if jq -e --arg id "$child1_id" \
  '.plan.action == "secret set" and .plan.cloudflare.action == "install" and .plan.cloudflare.candidate.id == $id and .plan.cloudflare.policy_diff.changed == true' \
  "$work/resp.json" >/dev/null; then
  pass "held approval carries typed Cloudflare plan"
else
  fail "held approval plan mismatch" "$(cat "$work/resp.json")"
fi

status=$(api_call "$KEDGR_ADMIN_TOKEN" GET "cloudflare/credential?name=CF_TOKEN")
expect_eq "status while held returns 200" 200 "$status"
if jq -e '.mode == "manual" and .revision == 0 and .current == null' "$work/resp.json" >/dev/null; then
  pass "active credential unchanged while held"
else
  fail "active credential changed while held" "$(cat "$work/resp.json")"
fi

calls_json=$(curl_local -f "http://$addr/_fake/calls") || die "read fake calls"
if jq -e 'all(.[]; .Method != "DELETE")' <<<"$calls_json" >/dev/null; then
  pass "zero provider DELETE calls occurred while held"
else
  fail "unexpected provider DELETE while held" "$calls_json"
fi

# 5. Approve installation -> commits value + metadata + agent readback in one approval (no second approval).
out=$(adm approve "$approval_id" --json 2>&1); code=$?
expect_code "approve managed Cloudflare install exits 0" 0 "$code" "$out"
expect_not_contains "approve output contains no candidate value" "$out" "$child1_secret"
if jq -e --arg id "$child1_id" \
  '.ok == true and .cloudflare.revision == 1 and .cloudflare.attempt_id == "att-e2e-1" and
   .cloudflare.token_id == $id and (.cloudflare.checks | length >= 3) and
   all(.cloudflare.checks[]; .state == "ok")' <<<"$out" >/dev/null; then
  pass "approval returned verified managed receipt"
else
  fail "approval receipt mismatch" "$out"
fi

status=$(api_call "$KEDGR_ADMIN_TOKEN" GET "approvals?status=pending")
expect_eq "pending approvals query returns 200" 200 "$status"
expect_eq "no second installation approval was created" "0" "$(jq 'length' "$work/resp.json")"

status=$(api_call "$KEDGR_ADMIN_TOKEN" GET "cloudflare/credential")
expect_eq "managed status after approve returns 200" 200 "$status"
expect_not_contains "managed status contains no candidate value" "$(cat "$work/resp.json")" "$child1_secret"
if jq -e --arg id "$child1_id" \
  '.mode == "managed" and .secret_name == "CF_TOKEN" and .revision == 1 and
   .current.id == $id and .previous == null and (.checks | length >= 3) and
   all(.checks[]; .state == "ok")' "$work/resp.json" >/dev/null; then
  pass "managed credential verified through status after approval"
else
  fail "managed status after approval mismatch" "$(cat "$work/resp.json")"
fi

# 6. Repeat with a candidate deleted before approval AND a stale revision; both must refuse writes.
status=$(api_call "$KEDGR_CIADMIN_TOKEN" POST "secrets" "$work/child2.json")
expect_eq "second install held with 202" 202 "$status"
del_approval_id=$(jq -er '.approval_id' "$work/resp.json") || die "read second held approval ID" "$(cat "$work/resp.json")"

del_code=$(curl_local -o /dev/null -w '%{http_code}' -X DELETE \
  -H "Authorization: Bearer $oauth_access" \
  "http://$addr/client/v4/accounts/$account/tokens/$child2_id")
expect_eq "delete candidate 2 at fake Cloudflare before approval" 200 "$del_code"

status=$(api_call "$KEDGR_ADMIN_TOKEN" POST "approvals/$del_approval_id/approve")
expect_eq "approval of deleted candidate is refused" 400 "$status"
expect_not_contains "deleted-candidate refusal contains no secret" "$(cat "$work/resp.json")" "$child2_secret"

status=$(api_call "$KEDGR_ADMIN_TOKEN" POST "secrets" "$work/child3.json")
expect_eq "stale revision install is refused with 409" 409 "$status"
expect_not_contains "stale-revision refusal contains no secret" "$(cat "$work/resp.json")" "$child3_secret"

status=$(api_call "$KEDGR_ADMIN_TOKEN" GET "cloudflare/credential")
expect_eq "status after refused writes returns 200" 200 "$status"
if jq -e --arg id "$child1_id" '.mode == "managed" and .revision == 1 and .current.id == $id and .previous == null' "$work/resp.json" >/dev/null; then
  pass "refused deleted-candidate and stale-revision writes preserved revision 1"
else
  fail "state changed after refused writes" "$(cat "$work/resp.json")"
fi

# 7. Restart agent, rotate state key, and exercise state-backup/restore; verify identity via status without printing credential.
stop_agent || die "stop agent for restart"
start_agent >/dev/null 2>&1 || die "restart agent"

status=$(api_call "$KEDGR_ADMIN_TOKEN" GET "cloudflare/credential")
expect_eq "status after restart returns 200" 200 "$status"
expect_not_contains "post-restart status contains no credential" "$(cat "$work/resp.json")" "$child1_secret"
if jq -e --arg id "$child1_id" '.mode == "managed" and .revision == 1 and .current.id == $id and all(.checks[]; .state == "ok")' "$work/resp.json" >/dev/null; then
  pass "managed identity survived agent restart"
else
  fail "managed identity after restart" "$(cat "$work/resp.json")"
fi

{
  base_manifest
  cat <<YML
destinations:
  offsite:
    type: s3
    endpoint: http://$S3_LISTEN
    bucket: $S3_BUCKET
    region: us-east-1
    access_key_secret: S3_ACCESS_KEY
    secret_key_secret: S3_SECRET_KEY
state_backup:
  destination: offsite
YML
} | write_manifest
out=$(printf 'AKIAE2ETESTACCESS' | adm secret set S3_ACCESS_KEY 2>&1); code=$?
expect_code "store S3_ACCESS_KEY" 0 "$code" "$out"
out=$(printf 'e2e-test-secret-key-0123456789' | adm secret set S3_SECRET_KEY 2>&1); code=$?
expect_code "store S3_SECRET_KEY" 0 "$code" "$out"
out=$(adm apply --manifest-dir "$MAN" 2>&1); code=$?
expect_code "apply state_backup destination settings" 0 "$code" "$out"

old_key_sum=$(sha256sum "$RUN/state.key" | cut -d' ' -f1)
out=$(adm key rotate 2>&1); code=$?
expect_code "key rotate with managed Cloudflare credential" 0 "$code" "$out"
expect_not_contains "key rotate prints no Cloudflare credential" "$out" "$child1_secret"
new_key_sum=$(sha256sum "$RUN/state.key" | cut -d' ' -f1)
if [ "$new_key_sum" != "$old_key_sum" ]; then
  pass "state key rotated"
else
  fail "state key rotated" "key digest unchanged"
fi

status=$(api_call "$KEDGR_ADMIN_TOKEN" GET "cloudflare/credential")
expect_eq "status after key rotate returns 200" 200 "$status"
expect_not_contains "post-rotate status contains no credential" "$(cat "$work/resp.json")" "$child1_secret"
if jq -e --arg id "$child1_id" '.mode == "managed" and .revision == 1 and .current.id == $id and all(.checks[]; .state == "ok")' "$work/resp.json" >/dev/null; then
  pass "managed credential intact after key rotation"
else
  fail "managed credential after key rotation" "$(cat "$work/resp.json")"
fi

snap_json=$(adm state-backup --json 2>&1); code=$?
expect_code "state-backup after key rotate" 0 "$code" "$snap_json"
snap=$(jq -er '.key' <<<"$snap_json") || die "parse snapshot key" "$snap_json"
wait_for "previous key removal after state-backup" test ! -e "$RUN/state.key.prev" || die "state.key.prev not removed"

stop_agent || die "stop agent before state-restore"
mv "$RUN/state" "$RUN/state.live" || die "move live state aside"
state_moved=1
out=$(KEDGR_S3_ACCESS_KEY=AKIAE2ETESTACCESS KEDGR_S3_SECRET_KEY=e2e-test-secret-key-0123456789 \
  "$BIN" state-restore --project "$PROJECT" --endpoint "http://$S3_LISTEN" --bucket "$S3_BUCKET" \
  --region us-east-1 --object "$snap" --out "$RUN/state" --key-file "$RUN/state.key" 2>&1); code=$?
expect_code "state-restore with rotated key" 0 "$code" "$out"
expect_not_contains "state-restore prints no Cloudflare credential" "$out" "$child1_secret"
start_agent >/dev/null 2>&1 || die "start agent on restored state"
rm -rf "$RUN/state.live"
state_moved=

status=$(api_call "$KEDGR_ADMIN_TOKEN" GET "cloudflare/credential")
expect_eq "status after state-restore returns 200" 200 "$status"
expect_not_contains "post-restore status contains no credential" "$(cat "$work/resp.json")" "$child1_secret"
if jq -e --arg id "$child1_id" \
  '.mode == "managed" and .secret_name == "CF_TOKEN" and .revision == 1 and
   .current.id == $id and .previous == null and (.checks | length >= 3) and
   all(.checks[]; .state == "ok")' "$work/resp.json" >/dev/null; then
  pass "managed identity and checks verified after state-restore"
else
  fail "managed status after state-restore" "$(cat "$work/resp.json")"
fi

# 8. Ordinary import, delete and workload deployment consuming CF_TOKEN are refused; both redaction collectors hide it.
printf '{"secrets":[{"name":"CF_TOKEN","value":"overwrite-via-import"}]}' > "$work/import.json"
status=$(api_call "$KEDGR_ADMIN_TOKEN" POST "secrets/import" "$work/import.json")
expect_eq "ordinary secret import refuses managed CF_TOKEN with 409" 409 "$status"
expect_contains "ordinary secret import names managed refusal" "$(cat "$work/resp.json")" "managed Cloudflare credential"

out=$(adm secret rm CF_TOKEN 2>&1); code=$?
expect_code "ordinary secret delete refuses managed CF_TOKEN" 1 "$code" "$out"
expect_contains "ordinary secret delete names managed refusal" "$out" "managed Cloudflare credential"

cat <<YML | write_manifest
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    env:
      secret: [CF_TOKEN]
    roles:
      main:
        port: 80
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
out=$(adm deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "workload deployment consuming managed CF_TOKEN is refused" 1 "$code" "$out"
expect_contains "workload deployment names managed Cloudflare refusal" "$out" "secret CF_TOKEN is a managed Cloudflare credential, not a workload secret"
expect_not_contains "workload refusal leaks no credential" "$out" "$child1_secret"

# Redeploy web without CF_TOKEN and verify BOTH deployment and agent log redaction hide child1_secret
# (agent log redaction still reads CF_TOKEN via CloudflareSecret because v1's history referenced CF_TOKEN).
cat <<YML | write_manifest
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
out=$(adm deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy clean web app for redaction and ingress checks" 0 "$code" "$out"

# Feed child1_secret via interactive stdin into /tmp/probe, then emit it to both exec output (deploy redactor)
# and PID 1 stdout (agent log redactor).
out=$(adm exec web -i -- sh -c 'cat > /tmp/probe' < "$work/child1.secret" 2>&1); code=$?
expect_code "seed redaction probe inside web container" 0 "$code" "$out"
expect_not_contains "seed exec leaks no credential" "$out" "$child1_secret"

exec_out=$(adm exec web -- sh -c 'v=$(cat /tmp/probe); printf "agent-log-probe:%s\n" "$v" > /proc/1/fd/1; printf "deploy-exec-probe:%s\n" "$v"' 2>&1); code=$?
expect_code "exec redaction probe succeeds" 0 "$code" "$exec_out"
expect_contains "deployment redactor hides managed credential in exec output" "$exec_out" "deploy-exec-probe:[redacted]"
expect_not_contains "exec output leaks no managed credential" "$exec_out" "$child1_secret"

logs_has_probe() {
  logs_out=$(adm logs web --tail 50 2>&1) && [[ $logs_out == *"agent-log-probe:"* ]]
}
wait_for "agent logs contain probe line" logs_has_probe || die "read web logs for redaction probe" "${logs_out:-}"
logs_out=$(adm logs web --tail 50 2>&1); code=$?
expect_code "agent logs query succeeds" 0 "$code" "$logs_out"
expect_contains "agent log redactor hides managed credential" "$logs_out" "agent-log-probe:[REDACTED]"
expect_not_contains "agent logs leak no managed credential" "$logs_out" "$child1_secret"

# 9. Ingress and destroy previews under the restricted zone set show reconnect and retained-tunnel explanations.
refuse_existing_fixture_name service "$connector" || die "reserve connector service"
mkdir -p "$work/stage/usr/local/bin"
install -m 755 "$CFD_BIN" "$work/stage/usr/local/bin/cloudflared"
tar -C "$work/stage" -cf "$work/connector.tar" usr/local/bin/cloudflared
d import --change 'ENTRYPOINT ["cloudflared"]' \
  --change 'ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
  --change "LABEL kedgr.e2e.cfagent=$owner" "$work/connector.tar" "$tag" >/dev/null
image_imported=1
d push "$tag" > "$LOG/cfagent-connector-push.log"
pinned=$(d image inspect "$tag" | jq -er --arg prefix "$repo@sha256:" \
  '.[0].RepoDigests | map(select(startswith($prefix))) | select(length == 1) | .[0]') || die "pin connector image"

write_ingress_manifest() {
  local host=$1
  cat <<YML | write_manifest
project: $PROJECT
ingress:
  cloudflare:
    account_id: $account
    api_token_secret: CF_TOKEN
    image: $pinned
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        hostnames: [$host]
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
}

# 9a. Ingress preview for an unauthorized zone (unauth.example) refuses with reconnect guidance.
write_ingress_manifest "blocked.unauth.example"
out=$(adm ingress apply --dry-run --manifest-dir "$MAN" 2>&1); code=$?
expect_code "ingress preview for unauthorized zone is refused" 1 "$code" "$out"
expect_contains "ingress preview shows reconnect explanation" "$out" "managed Cloudflare credential does not cover the required account or zones; run kedgr cloudflare connect"
expect_not_contains "ingress refusal leaks no credential" "$out" "$child1_secret"

# 9b. Ingress preview and apply for the authorized zone (example.com) succeed under the restricted managed credential.
write_ingress_manifest "app.example.com"
out=$(adm ingress apply --dry-run --manifest-dir "$MAN" 2>&1); code=$?
expect_code "ingress preview for authorized zone succeeds" 0 "$code" "$out"
expect_not_contains "authorized ingress preview leaks no credential" "$out" "$child1_secret"

ingress_applied=1
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1); code=$?
expect_code "ingress apply for authorized zone succeeds" 0 "$code" "$out"
expect_not_contains "ingress apply leaks no credential" "$out" "$child1_secret"

created_status=$(adm ingress status --json) || die "capture created tunnel before restricted preview"
created_tunnel_id=$(jq -er '.tunnel.id | select(type == "string" and length > 0)' <<<"$created_status") || die "read created tunnel ID"
created_tunnel_name=$(jq -er '.tunnel.name | select(type == "string" and length > 0)' <<<"$created_status") || die "read created tunnel name"
created_target="$created_tunnel_name-${created_tunnel_id:0:8}-kept-by-kedgr"
preview_before=$(curl_local -f "http://$addr/_fake/state") || die "read provider before restricted preview"

# 9c. Destroy preview under the restricted managed credential retains the tunnel with the fixed explanation.
destroy_out=$(adm destroy --dry-run --tunnel --confirm "$PROJECT/$ENVN" --json 2>&1); code=$?
expect_code "destroy preview under restricted credential exits 0" 0 "$code" "$destroy_out"
expect_not_contains "destroy preview leaks no credential" "$destroy_out" "$child1_secret"
retained_reason="managed Cloudflare credential is restricted to configured zones and cannot verify whether records in other zones point at the tunnel; delete the tunnel in Cloudflare and run kedgr destroy --tunnel again"
if jq -e --arg reason "$retained_reason" --arg notice "will rename the kept tunnel to $created_target" --arg id "$created_tunnel_id" --arg name "$created_tunnel_name" \
  '.destroy.tunnel.id == $id and .destroy.tunnel.name == $name and .destroy.tunnel.delete == false and .destroy.tunnel.reasons == [$reason, $notice]' <<<"$destroy_out" >/dev/null; then
  pass "destroy preview explains why tunnel is retained under restricted zone set"
else
  fail "destroy preview retained-tunnel explanation mismatch" "$destroy_out"
fi

preview_after=$(curl_local -f "http://$addr/_fake/state") || die "read provider after restricted preview"
jq -e --argjson before "$preview_before" '. == $before' <<<"$preview_after" >/dev/null || die "restricted preview changed provider state"
pass "restricted preview proposed $created_target ($created_tunnel_id) without provider writes"

# Clean up applied ingress and web app explicitly and assert clean removal.
base_manifest | write_manifest
out=$(adm ingress apply --manifest-dir "$MAN" 2>&1); code=$?
expect_code "remove managed ingress cleanly" 0 "$code" "$out"
ingress_applied=
out=$(adm remove web 2>&1); code=$?
expect_code "remove web app cleanly" 0 "$code" "$out"
web_deployed=

finish
