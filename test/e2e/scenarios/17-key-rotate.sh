#!/bin/bash
# 17-key-rotate proves `key rotate` on the real agent. A secret reaches its container before a rotation and after it, on the
# next deploy. A dry run changes nothing. The rotation prints key IDs and the command that copies the key, never a key; it
# keeps the old key as <key>.prev, records key_rotate in the audit log and shows a state_key check in the doctor. An agent
# token cannot rotate. The agent starts again with only the new key, and refuses the environment with only the old one. A
# rotation whose key files cannot be renamed leaves key.next, and another rotation is refused until a restart settles it. A
# key file replaced under the running agent is kept as key.displaced.<id>, and the rotation keeps the key in use as key.prev.
# `key id` and `key save`, which need no agent, check the key file and keep a copy of it.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

key=$RUN/state.key
svc="$PROJECT-$ENVN-web-main"

# key_sum: the SHA-256 of the key file. key_hex: the key itself, which no output may contain.
key_sum() { sha256sum "$key" | cut -d' ' -f1; }
key_hex() { od -An -v -tx1 "$1" | tr -d ' \n'; }

# The web app takes DATABASE_URL from the secret WEB_DB.
cat <<YML | write_manifest
project: $PROJECT
network: $NETWORK
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
    env:
      secret:
        - DATABASE_URL: WEB_DB
YML

# 1. A secret is set and reaches the container of the first deploy.
out=$(printf 'postgres://before-the-rotation' | adm secret set WEB_DB 2>&1); code=$?
expect_code "secret WEB_DB is set" 0 "$code" "$out"
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v1 before the rotation" 0 "$code" "$out"
expect_contains "the service runs with the value of WEB_DB" "$(service_spec "$svc")" '"DATABASE_URL=postgres://before-the-rotation"'

old_sum=$(key_sum)
old_hex=$(key_hex "$key")
cp "$key" "$RUN/old.key"

# 2. A dry run counts the sealed values and changes nothing.
out=$(adm key rotate --dry-run 2>&1); code=$?
expect_code "key rotate --dry-run" 0 "$code" "$out"
expect_contains "the dry run says it changed nothing" "$out" "nothing changed"
expect_eq "the dry run leaves the key file as it was" "$old_sum" "$(key_sum)"
if [ -e "$key.prev" ] || [ -e "$key.next" ]; then fail "the dry run leaves no key.prev or key.next" "one exists"; else pass "the dry run leaves no key.prev or key.next"; fi

# 3. An agent token cannot rotate the key, and nothing changes.
out=$(ci key rotate 2>&1); code=$?
expect_code "an agent token's key rotate is refused" 1 "$code" "$out"
expect_eq "the refused rotation leaves the key file as it was" "$old_sum" "$(key_sum)"

# 4. The rotation prints the IDs and the copy command, never the key.
out=$(adm key rotate 2>&1); code=$?
expect_code "key rotate" 0 "$code" "$out"
expect_contains "it says what it resealed" "$out" "rotated the state key: "
expect_contains "it says the previous key is kept" "$out" "the previous key is kept on the server until the next state snapshot succeeds"
expect_contains "it recommends saving the new key" "$out" "run kedgr setup for this environment again"
expect_contains "it prints the command that copies the new key" "$out" "set -C; sudo cat $key > ~/$PROJECT.$ENVN.key."
expect_not_contains "it never prints the old key" "$out" "$old_hex"
expect_not_contains "it never prints the new key" "$out" "$(key_hex "$key")"
if [ "$(key_sum)" != "$old_sum" ]; then pass "the key file holds a new key"; else fail "the key file holds a new key" "it is unchanged"; fi
expect_eq "the old key is kept as key.prev" "$old_sum" "$(sha256sum "$key.prev" | cut -d' ' -f1)"
if [ -e "$key.next" ]; then fail "no key.next is left" "it exists"; else pass "no key.next is left"; fi
expect_eq "the key file is private" "600" "$(stat -c '%a' "$key")"

out=$(adm audit 2>&1); code=$?
expect_code "audit answers" 0 "$code" "$out"
expect_contains "the audit records key_rotate" "$out" "action: key_rotate"
out=$(adm doctor 2>&1); code=$?
expect_contains "the doctor says the previous key is kept" "$out" "previous key kept until the next state snapshot succeeds"
# `key id` names the key in the file as the doctor names the key the agent uses.
report=$(adm doctor --json 2>/dev/null)
doctor_key=$(jq -r '.key_id // empty' <<<"$report")
out=$("$BIN" key id "$key" 2>&1); code=$?
expect_code "key id reads the key file" 0 "$code" "$out"
expect_eq "key id prints the key_id of the doctor" "${doctor_key:-the doctor gave no key_id}" "$out"

# `key save` keeps a downloaded copy, open to others as a browser leaves it, in the key folder of a home of this run.
key_home=$RUN/key-save-home
download=$RUN/kedgr.$PROJECT.$ENVN.$doctor_key.key
kept=$key_home/.kedgr/keys/${download##*/}
mkdir "$key_home" && cp "$key" "$download" && chmod 644 "$download" || { fail "write the downloaded key copy" "mkdir, cp or chmod failed"; finish; }
out=$(HOME=$key_home "$BIN" key save "$download" 2>&1); code=$?
expect_code "key save keeps the downloaded copy" 0 "$code" "$out"
expect_eq "key save prints the path and leaves the download" "$(printf 'saved %s\n%s is still there and can be deleted' "$kept" "$download")" "$out"
if cmp -s "$key" "$kept"; then pass "the saved copy holds the key"; else fail "the saved copy holds the key" "it differs or is missing"; fi
expect_eq "the saved copy is private" "600" "$(stat -c '%a' "$kept")"
out=$(HOME=$key_home "$BIN" key save "$download" --json 2>/dev/null); code=$?
expect_code "key save again" 0 "$code" "$out"
expect_eq "it says the copy is already there" "already_saved $kept" "$(jq -r '"\(.status) \(.path)"' <<<"$out")"
out=$(HOME=$key_home "$BIN" key id "$kept" 2>&1); code=$?
expect_code "key id accepts the saved copy" 0 "$code" "$out"
expect_eq "the saved copy has the key_id of the doctor" "$doctor_key" "$out"

# 5. A deploy after the rotation still gives the container its secret.
out=$(adm deploy web --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v2 after the rotation" 0 "$code" "$out"
expect_contains "the service still runs with the value of WEB_DB" "$(service_spec "$svc")" '"DATABASE_URL=postgres://before-the-rotation"'
out=$(adm secret list 2>&1); code=$?
expect_code "secret list after the rotation" 0 "$code" "$out"
expect_contains "WEB_DB is still stored" "$out" "WEB_DB"

# 6. The agent starts again with only the new key, which opens everything.
new_sum=$(key_sum)
stop_agent
mv "$key.prev" "$RUN/prev.saved"
start_agent >/dev/null 2>&1; code=$?
expect_code "the agent starts with only the new key" 0 "$code"
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v1 with only the new key" 0 "$code" "$out"
expect_contains "the secret still reaches the container" "$(service_spec "$svc")" '"DATABASE_URL=postgres://before-the-rotation"'
expect_eq "the restart leaves the key file as it was" "$new_sum" "$(key_sum)"

# 7. The host stays up, but the environment refuses requests when the old key cannot open its state.
stop_agent
cp "$key" "$RUN/new.key"
cp "$RUN/old.key" "$key"
chmod 600 "$key"
start_agent >/dev/null 2>&1; code=$?
expect_code "the host starts with the old key" 0 "$code"
body=$RUN/old-key-response.json
status=$(curl_local -o "$body" -w '%{http_code}' -H "Authorization: Bearer $KEDGR_ADMIN_TOKEN" \
  "http://$AGENT_LISTEN/v1/projects/$PROJECT/environments/$ENVN/agent")
expect_eq "the environment refuses the old key" 503 "$status"
expect_eq "the environment reports startup failure" environment_failed "$(jq -r '.code' "$body")"
expect_contains "the agent says the key does not open the state" "$(cat "$LOG/agent.log")" "the key does not open this state"
stop_agent

# 8. Put the new key back: the agent starts and the secret is still there.
cp "$RUN/new.key" "$key"
chmod 600 "$key"
start_agent >/dev/null 2>&1; code=$?
expect_code "the agent starts again with the new key" 0 "$code"
out=$(adm secret list 2>&1); code=$?
expect_code "secret list with the new key" 0 "$code" "$out"
expect_contains "WEB_DB is still stored after the restarts" "$out" "WEB_DB"

# 9. A leftover key.prev.tmp keeps the agent from renaming its key files: the rotation commits, so the state is sealed with
# the key in key.next. Another rotation, a dry run included, is refused and leaves key.next as it was. A restart settles it.
incomplete="the state key files are not settled"
settled_sum=$(key_sum)
mkdir "$key.prev.tmp" && (set -C; : >"$key.prev.tmp/obstacle") || { fail "create the key.prev.tmp fixture" "it exists or cannot be created"; finish; }
out=$(adm key rotate 2>&1); code=$?
expect_code "a rotation whose key files cannot be renamed fails" 1 "$code" "$out"
expect_contains "it says the key files are not in place" "$out" "$incomplete"
expect_eq "the key file still holds the settled key" "$settled_sum" "$(key_sum)"
if [ -f "$key.next" ]; then pass "the new key is in key.next"; else fail "the new key is in key.next" "it is missing"; fi
rm -- "$key.prev.tmp/obstacle" && rmdir -- "$key.prev.tmp" || { fail "remove the key.prev.tmp fixture" "it holds more than the marker"; finish; }
next_sum=$(sha256sum "$key.next" | cut -d' ' -f1)
out=$(adm key rotate 2>&1); code=$?
expect_code "a rotation while key.next exists is refused" 1 "$code" "$out"
expect_contains "the refusal says the key files are not in place" "$out" "$incomplete"
out=$(adm key rotate --dry-run 2>&1); code=$?
expect_code "a dry run while key.next exists is refused" 1 "$code" "$out"
expect_contains "the dry run's refusal says the key files are not in place" "$out" "$incomplete"
expect_eq "the refusals leave key.next as it was" "$next_sum" "$(sha256sum "$key.next" | cut -d' ' -f1)"
expect_eq "the refusals leave the key file as it was" "$settled_sum" "$(key_sum)"
stop_agent
start_agent >/dev/null 2>&1; code=$?
expect_code "the agent starts and settles the key files" 0 "$code"
expect_eq "the key file holds the key from key.next" "$next_sum" "$(key_sum)"
if [ -e "$key.next" ]; then fail "no key.next is left after the restart" "it exists"; else pass "no key.next is left after the restart"; fi
out=$(adm secret list 2>&1); code=$?
expect_code "secret list after the settled rotation" 0 "$code" "$out"
expect_contains "WEB_DB is still stored after the settled rotation" "$out" "WEB_DB"
out=$(adm key rotate 2>&1); code=$?
expect_code "the settled agent rotates again" 0 "$code" "$out"

# 10. Another valid key in the key file under the running agent: a dry run changes nothing, and the rotation writes the key in
# use back, keeps it as key.prev and keeps the replacement beside it as key.displaced.<id>. The agent starts again.
# key_files lists the key file and every file named after it in $RUN, one name per line, sorted.
key_files() { (cd "$RUN" && find . -maxdepth 1 -name 'state.key*' -printf '%f\n' | sort); }
# digest sets the variable named $1 to the SHA-256 of the file $2, and stops the scenario unless sha256sum succeeds and prints
# exactly one digest.
digest() {
  local d
  d=$(sha256sum -- "$2" | cut -d' ' -f1) || { fail "digest $2" "sha256sum failed"; finish; }
  [[ $d =~ ^[0-9a-f]{64}$ ]] || { fail "digest $2" "not one SHA-256 digest: $d"; finish; }
  printf -v "$1" '%s' "$d"
}
out=$(key_files); code=$?
expect_code "list the key files before the replacement" 0 "$code" "$out"
expect_eq "only the key file and key.prev exist before the replacement" "$(printf 'state.key\nstate.key.prev')" "$out"
digest settled_sum "$key"
head -c 32 /dev/urandom >"$RUN/replacement.key" || { fail "write the replacement key" "head failed"; finish; }
replacement_sum=$({ printf 'berthy-state-key-id\000'; cat "$RUN/replacement.key"; } | sha256sum | cut -d' ' -f1) ||
  { fail "derive the replacement key's ID" "sha256sum failed"; finish; }
[[ $replacement_sum =~ ^[0-9a-f]{64}$ ]] || { fail "derive the replacement key's ID" "not one SHA-256 digest: $replacement_sum"; finish; }
replacement_id=${replacement_sum:0:16}
cp "$RUN/replacement.key" "$key" && chmod 600 "$key" || { fail "replace the key file" "cp or chmod failed"; finish; }
out=$(adm key rotate --dry-run 2>&1); code=$?
expect_code "a dry run over the replaced key file" 0 "$code" "$out"
if cmp -s "$RUN/replacement.key" "$key"; then pass "the dry run leaves the replacement in the key file"; else fail "the dry run leaves the replacement in the key file" "it changed"; fi
out=$(key_files); code=$?
expect_code "list the key files after the dry run" 0 "$code" "$out"
expect_eq "the dry run displaces nothing and stages no key.next" "$(printf 'state.key\nstate.key.prev')" "$out"
out=$(adm key rotate 2>&1); code=$?
expect_code "a rotation over the replaced key file" 0 "$code" "$out"
digest prev_sum "$key.prev"
expect_eq "key.prev holds the settled key" "$settled_sum" "$prev_sum"
out=$(key_files); code=$?
expect_code "list the key files after the rotation" 0 "$code" "$out"
expect_eq "the replacement is kept as key.displaced.<id>, and no key.next is left" \
  "$(printf 'state.key\nstate.key.displaced.%s\nstate.key.prev' "$replacement_id")" "$out"
if cmp -s "$RUN/replacement.key" "$key.displaced.$replacement_id"; then pass "key.displaced.<id> holds the replacement byte for byte"; else fail "key.displaced.<id> holds the replacement byte for byte" "it differs"; fi
digest rotated_sum "$key"
stop_agent
start_agent >/dev/null 2>&1; code=$?
expect_code "the agent starts after the rotation over the replacement" 0 "$code"
digest restarted_sum "$key"
expect_eq "the restart leaves the rotated key file as it was" "$rotated_sum" "$restarted_sum"
out=$(adm secret list 2>&1); code=$?
expect_code "secret list after the rotation over the replacement" 0 "$code" "$out"
expect_contains "WEB_DB is still stored after the rotation over the replacement" "$out" "WEB_DB"
out=$(adm deploy web --version v2 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy v2 after the rotation over the replacement" 0 "$code" "$out"
expect_contains "the secret reaches the container after the rotation over the replacement" "$(service_spec "$svc")" '"DATABASE_URL=postgres://before-the-rotation"'

finish
