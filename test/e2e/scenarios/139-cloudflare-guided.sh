#!/bin/bash
# C2 step 5: missing manifest fields stop setup before SSH or Cloudflare.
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
started=""; fake_started=""
die() { fail "$1" "${2:-}"; exit 1; }
cleanup() {
  if [ -n "$fake_started" ]; then stop_proc "$cf_pid" "$CF_BIN" || :; fi
  if [ -n "$started" ]; then bash "$fixture" rm "$server" >/dev/null 2>&1 || echo "could not remove setup fixture" >&2; fi
  rm -rf "$work"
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
# C1/C2 later: activated-target sign-in, manual/later choices, held outcomes and rerun setup.
finish
