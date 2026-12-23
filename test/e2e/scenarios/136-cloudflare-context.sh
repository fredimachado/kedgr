#!/bin/bash
# Verify shared #655 context selection, profile-scoped links, previews without
# an account_id, refusal guards, and checkout-free remote status.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
umask 077

work=$(mktemp -d "$RUN/cf-context.XXXXXX") || exit 1
shop_dir="$work/shop"
shop2_dir="$work/shop2"
override_dir="$work/override"
blog_dir="$work/blog"
api_dir="$work/api"
missing_dir="$work/missing-acct"
delegated_dir="$work/delegated"
empty_dir="$work/empty"
mkdir -p "$shop_dir/.kedgr" "$shop2_dir/.kedgr" "$override_dir/.kedgr" "$blog_dir/.kedgr" "$api_dir/.kedgr" "$missing_dir/.kedgr" "$delegated_dir/.kedgr" "$empty_dir" || exit 1

cf_pid="$RUN/fakecloudflare-136.pid"
cf_log="$LOG/fakecloudflare-136.log"
client_id="000000000000000000000000000000a1"
acct_shop="acct-136-shop"
acct_del="acct-136-del"
blog_proj="${PROJECT}-b"
api_proj="${PROJECT}-a"
login_pid=""
fake_started=""

die() { fail "$1" "${2:-}"; finish; }

cleanup() {
  local code=$?
  if [ -n "$login_pid" ] && kill -0 "$login_pid" 2>/dev/null; then
    kill -TERM "$login_pid" 2>/dev/null || :
    wait "$login_pid" 2>/dev/null || :
  fi
  if [ -n "$fake_started" ]; then
    stop_proc "$cf_pid" "$CF_BIN" || :
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT

(umask 077; openssl rand -hex 32 >"$work/token") || die "create fake token"
spawn "$cf_pid" "$cf_log" "$CF_BIN" -listen 127.0.0.1:0 -account "$acct_shop" -token-file "$work/token" -zones unused.test
fake_started=1
serving='^fakecloudflare serving (127\.0\.0\.1:[1-9][0-9]*)$'
wait_for "context fake ready" grep -Eq "$serving" "$cf_log" || die "start context fake"
addr=$(sed -En "s/$serving/\1/p" "$cf_log" | sed -n '1p')
[ -n "$addr" ] || die "read context fake address"

cloudflare_oauth_runtime "http://$addr" files "http://127.0.0.1:0/oauth/callback" || die "configure context runtime"

# 1. Create shop, blog and api checkouts and isolated profile configs with different links.
agent_url=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url' "$RUN/admin.json") || die "read agent URL"
token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$RUN/admin.json") || die "read token env"

profile_a="$work/profile-a.json"
profile_b="$work/profile-b.json"
profile_unlinked="$work/profile-unlinked.json"
profile_stale="$work/profile-stale.json"
profile_badlinks="$work/profile-badlinks.json"

jq -n --arg p "$PROJECT" --arg pb "$blog_proj" --arg pa "$api_proj" --arg e "$ENVN" --arg u "$agent_url" --arg te "$token_env" '{
  projects: {
    ($p):  {environments: {($e): {url: $u, token_env: $te}}},
    ($pb): {environments: {($e): {url: $u, token_env: $te}}},
    ($pa): {environments: {($e): {url: $u, token_env: $te}}}
  }
}' >"$profile_a" || die "write profile A"
cp "$profile_a" "$profile_b" || die "copy profile B"
cp "$profile_a" "$profile_unlinked" || die "copy unlinked profile"
cp "$profile_a" "$profile_stale" || die "copy stale profile"
cp "$profile_a" "$profile_badlinks" || die "copy badlinks profile"

cat <<YML >"$shop_dir/.kedgr/kedgr.yml"
project: $PROJECT
network: $NETWORK
ingress:
  cloudflare:
    account_id: $acct_shop
    api_token_secret: CF_TOKEN
    dns: true
    tunnel: $PROJECT-$ENVN-ctx
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        hostnames:
          - app.example.com
YML
cat <<YML >"$shop_dir/.kedgr/kedgr.$ENVN.yml"
apps:
  storefront:
    kind: compose
    file: compose.yml
    hostnames:
      - {hostname: www.shop.test, service: web, port: 80}
YML

sed 's/app\.example\.com/alt.example.com/' "$shop_dir/.kedgr/kedgr.yml" >"$shop2_dir/.kedgr/kedgr.yml"
sed 's/app\.example\.com/override.example.com/' "$shop_dir/.kedgr/kedgr.yml" >"$override_dir/.kedgr/kedgr.yml"
sed "s/^project: $PROJECT/project: $blog_proj/; s/app\.example\.com/blog.example.com/" "$shop_dir/.kedgr/kedgr.yml" >"$blog_dir/.kedgr/kedgr.yml"
sed "s/^project: $PROJECT/project: $api_proj/; s/app\.example\.com/api.example.com/" "$shop_dir/.kedgr/kedgr.yml" >"$api_dir/.kedgr/kedgr.yml"
sed 's/app\.example\.com/child.sub.example.com/' "$shop_dir/.kedgr/kedgr.yml" >"$delegated_dir/.kedgr/kedgr.yml"

out=$("$CF_CLI_BIN" context link --config "$profile_a" --manifest-dir "$shop_dir" 2>&1); code=$?
expect_code "link shop in profile A" 0 "$code" "$out"
out=$("$CF_CLI_BIN" context link --config "$profile_a" --manifest-dir "$blog_dir" 2>&1); code=$?
expect_code "link blog in profile A" 0 "$code" "$out"
out=$("$CF_CLI_BIN" context link --config "$profile_a" --manifest-dir "$api_dir" 2>&1); code=$?
expect_code "link api in profile A" 0 "$code" "$out"
out=$("$CF_CLI_BIN" context link --config "$profile_b" --manifest-dir "$shop2_dir" 2>&1); code=$?
expect_code "link shop2 in profile B" 0 "$code" "$out"
cp "$work/profile-b.links.json" "$work/profile-b.links.orig" || die "snapshot profile B links"

# Complete headless OAuth login with two accounts (including delegated subzone).
"$CF_CLI_BIN" cloudflare login --permissions dns --no-browser --json >"$work/login.out" 2>"$work/login.err" </dev/null &
login_pid=$!
wait_for "context login start link" grep -Eq 'http://127\.0\.0\.1:[0-9]+/oauth/start/' "$work/login.err" || die "capture context start link"
start=$(grep -Eo 'http://127\.0\.0\.1:[0-9]+/oauth/start/[A-Za-z0-9_-]+' "$work/login.err" | sed -n '1p')
cb_host=${start#http://}; cb_host=${cb_host%%/*}
payload=$(jq -cn --arg cid "$client_id" --arg cb "http://$cb_host/oauth/callback" --arg a1 "$acct_shop" --arg a2 "$acct_del" '{
  client_id: $cid,
  grant_id: "grant-136",
  redirect_uri: $cb,
  scopes: ["account-settings.read","zone.read","account-api-tokens.write","argotunnel.write","dns.write","offline_access"],
  accounts: [$a1, $a2],
  account_fixtures: [{id: $a1, name: "Shop account"}, {id: $a2, name: "Delegated account"}],
  zone_fixtures: [
    {account_id: $a1, name: "example.com"},
    {account_id: $a1, name: "shop.test"},
    {account_id: $a2, name: "sub.example.com"},
    {account_id: $a2, name: "other.net"}
  ]
}') || die "build context fixtures"
curl_local -f -X POST -H 'Content-Type: application/json' -d "$payload" "http://$addr/_fake/oauth" >/dev/null || die "seed context fixtures"
location() { curl_local -o /dev/null -D - "$1" | tr -d '\r' | sed -En 's/^[Ll]ocation: (.*)$/\1/p' | sed -n '1p'; }
authorize=$(location "$start") || die "open context start link"
callback=$(location "$authorize") || die "authorize context login"
curl_local -f "$callback" >/dev/null || die "complete context callback"
wait "$login_pid"; code=$?; login_pid=""
expect_code "context login succeeds" 0 "$code" "$(cat "$work/login.out")"

# 2. Empty directory -> connect --context shop/env --dry-run resolves both hostname sources.
cd "$empty_dir" || die "enter empty directory"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_a" --dry-run --json 2>"$work/empty.err"); code=$?
expect_code "empty directory preview succeeds" 0 "$code" "$out$(cat "$work/empty.err")"
if jq -e --arg p "$PROJECT" --arg e "$ENVN" --arg u "$agent_url" --arg a "$acct_shop" '
  .target_project == $p and .target_environment == $e and .agent_url == $u and
  .cloudflare_account.id == $a and .hostnames == ["app.example.com", "www.shop.test"]
' <<<"$out" >/dev/null; then
  pass "empty directory preview resolves agent, project, account, and both hostname sources"
else
  fail "empty directory preview" "$out"
fi

# 3. Foreign checkout (blog) -> shop command still uses shop link.
cd "$blog_dir" || die "enter blog directory"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_a" --dry-run --json 2>"$work/foreign.err"); code=$?
expect_code "foreign checkout preview succeeds" 0 "$code" "$out$(cat "$work/foreign.err")"
if jq -e --arg p "$PROJECT" '
  .target_project == $p and .hostnames == ["app.example.com", "www.shop.test"]
' <<<"$out" >/dev/null; then
  pass "blog checkout still uses shop linked manifest"
else
  fail "foreign checkout used wrong manifest" "$out"
fi

# 4. Second profile + one-invocation --manifest-dir override leaves saved link unchanged.
cd "$empty_dir" || die "return to empty directory"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_b" --manifest-dir "$override_dir/.kedgr" --dry-run --json 2>"$work/override.err"); code=$?
expect_code "manifest-dir override preview succeeds" 0 "$code" "$out$(cat "$work/override.err")"
if jq -e '.hostnames == ["override.example.com"]' <<<"$out" >/dev/null; then
  pass "manifest-dir override selects override checkout"
else
  fail "manifest-dir override hosts" "$out"
fi
if cmp -s "$work/profile-b.links.orig" "$work/profile-b.links.json"; then
  pass "manifest-dir override leaves saved profile link unchanged"
else
  fail "saved profile link was modified"
fi

# 5. Missing, stale and malformed links, mixed selectors, wrong manifest project,
#    wrong agent, wrong account, and delegated subzone: assert zero provider mutations.
curl_local -f -X DELETE "http://$addr/_fake/calls" >/dev/null || die "reset calls before negative checks"

out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_unlinked" --dry-run 2>&1); code=$?
expect_code "missing link refused" 1 "$code" "$out"
expect_contains "missing link guidance" "$out" "no manifest directory is linked"

stale_dir="$work/stale-checkout"
mkdir -p "$stale_dir/.kedgr" || die "mkdir stale"
cp "$shop_dir/.kedgr/kedgr.yml" "$stale_dir/.kedgr/kedgr.yml" || die "copy stale manifest"
"$CF_CLI_BIN" context link --config "$profile_stale" --manifest-dir "$stale_dir" >/dev/null 2>&1 || die "link stale"
rm -rf "$stale_dir"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_stale" --dry-run 2>&1); code=$?
expect_code "stale link refused" 1 "$code" "$out"
expect_contains "stale link guidance" "$out" "linked manifest directory"

printf '{broken\n' >"$work/profile-badlinks.links.json"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_badlinks" --dry-run 2>&1); code=$?
expect_code "malformed links refused" 1 "$code" "$out"
expect_contains "malformed links diagnostic" "$out" "invalid project links"

out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" -e "$ENVN" --config "$profile_a" --dry-run 2>&1); code=$?
expect_code "mixed selectors refused" 2 "$code" "$out"

out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_a" --manifest-dir "$blog_dir/.kedgr" --dry-run 2>&1); code=$?
expect_code "wrong manifest project refused" 1 "$code" "$out"
expect_contains "wrong manifest project names blog" "$out" "$blog_proj"

out=$("$CF_CLI_BIN" cloudflare connect --context "$blog_proj/$ENVN" --config "$profile_a" --dry-run 2>&1); code=$?
expect_code "wrong agent refused" 1 "$code" "$out"

out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_a" --account-id "$acct_del" --dry-run 2>&1); code=$?
expect_code "wrong account override refused" 1 "$code" "$out"
expect_contains "wrong account diagnostic" "$out" "conflicts with manifest"

out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_a" --manifest-dir "$delegated_dir/.kedgr" --dry-run 2>&1); code=$?
expect_code "delegated subzone mismatch refused" 1 "$code" "$out"
expect_contains "delegated subzone names owning account" "$out" "$acct_del"

calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after negative checks"
if jq -e '[.[] | select(.Operation == "tokens_create" or .Operation == "tokens_delete")] | length == 0' <<<"$calls" >/dev/null; then
  pass "all negative selection and delegation guards produce zero provider mutations"
else
  fail "negative checks produced provider mutations" "$calls"
fi

# 6. An image-only Cloudflare block: the preview finds the one account with the hostname's zone, leaves the source
#    files unchanged and creates no child token.
cat <<YML >"$missing_dir/.kedgr/kedgr.yml"
project: $PROJECT
network: $NETWORK
ingress:
  cloudflare:
    image: cloudflare/cloudflared:2026.11.0
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        port: 80
        hostnames:
          - app.example.com
YML
printf '{}\n' >"$missing_dir/.kedgr/kedgr.$ENVN.yml"
before_missing=$(sha256sum "$missing_dir/.kedgr/kedgr.yml" "$missing_dir/.kedgr/kedgr.$ENVN.yml") || die "hash missing fixture"

out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_a" --manifest-dir "$missing_dir/.kedgr" --dry-run --json 2>"$work/missing.err"); code=$?
expect_code "preview of an image-only block succeeds" 0 "$code" "$out$(cat "$work/missing.err")"
if jq -e --arg a "$acct_shop" '.cloudflare_account.id == $a and .target_secret == "CLOUDFLARE_API_TOKEN"' <<<"$out" >/dev/null; then
  pass "preview names the discovered account and the default secret"
else
  fail "image-only preview" "$out"
fi
after_missing=$(sha256sum "$missing_dir/.kedgr/kedgr.yml" "$missing_dir/.kedgr/kedgr.$ENVN.yml") || die "rehash missing fixture"
expect_eq "preview of an image-only block leaves manifest files byte-identical" "$before_missing" "$after_missing"

# 7. With DNS off no hostname narrows the accounts, so the preview asks for --account-id.
cat <<YML >"$missing_dir/.kedgr/kedgr.$ENVN.yml"
ingress:
  cloudflare:
    dns: false
YML
before_missing=$(sha256sum "$missing_dir/.kedgr/kedgr.yml" "$missing_dir/.kedgr/kedgr.$ENVN.yml") || die "hash ambiguous fixture"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_a" --manifest-dir "$missing_dir/.kedgr" --dry-run --json 2>&1); code=$?
expect_code "two eligible accounts are refused" 1 "$code" "$out"
expect_contains "two eligible accounts ask for --account-id" "$out" "multiple Cloudflare accounts are eligible ($acct_del, $acct_shop): specify --account-id"
out=$("$CF_CLI_BIN" cloudflare connect --context "$PROJECT/$ENVN" --config "$profile_a" --manifest-dir "$missing_dir/.kedgr" --account-id "$acct_shop" --dry-run --json 2>"$work/fixed.err"); code=$?
expect_code "preview succeeds with --account-id" 0 "$code" "$out$(cat "$work/fixed.err")"
if jq -e --arg a "$acct_shop" '.cloudflare_account.id == $a and .hostnames == ["app.example.com"]' <<<"$out" >/dev/null; then
  pass "--account-id selects the account"
else
  fail "preview with --account-id" "$out"
fi
after_missing=$(sha256sum "$missing_dir/.kedgr/kedgr.yml" "$missing_dir/.kedgr/kedgr.$ENVN.yml") || die "rehash ambiguous fixture"
expect_eq "account selection leaves manifest files byte-identical" "$before_missing" "$after_missing"
calls=$(curl_local -f "http://$addr/_fake/calls") || die "read calls after the previews without account_id"
if jq -e '[.[] | select(.Operation == "tokens_create" or .Operation == "tokens_delete")] | length == 0' <<<"$calls" >/dev/null; then
  pass "previews without account_id issue no child token"
else
  fail "previews without account_id issued a token" "$calls"
fi

# 8. Remove checkout entirely and run remote environment status.
rm -rf "$shop_dir"
cd "$empty_dir" || die "enter empty directory for remote status"
out=$("$CF_CLI_BIN" cloudflare status --context "$PROJECT/$ENVN" --config "$profile_a" --json 2>"$work/status.err"); code=$?
expect_code "remote status succeeds after checkout removal" 0 "$code" "$out$(cat "$work/status.err")"
if jq -e --arg p "$PROJECT" --arg e "$ENVN" '.project == $p and .environment == $e' <<<"$out" >/dev/null; then
  pass "remote status reaches the correct agent without any checkout"
else
  fail "remote status output" "$out"
fi

finish
