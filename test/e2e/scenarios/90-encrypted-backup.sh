#!/bin/bash
# 90-encrypted-backup proves `backups.<name>.encrypt` on the real agent and the fake S3. A volume backup and a command backup,
# both larger than three sealed chunks, are taken as plaintext and then sealed: a sealed object starts with BERTHYE1, is not
# gzip, never holds the seeded marker, and its sidecar names the state key's ID; `restore --into` and `restore --exec` give back
# the seeded bytes. After `key rotate` and `state-backup` (which removes the previous key file), and again after the state is
# rebuilt from that snapshot with `state-restore`, the pre-rotation sealed backup still restores. A sidecar naming the other
# key fails with `backup could not be decrypted` and leaves no volume; one naming a key the agent does not hold is refused at
# --dry-run with `backup key unavailable`. Ciphertext altered or cut, with a sidecar rewritten to match, never restores: the
# command never starts and no volume is left. A refused upload lists no backup. The agent log never holds a state key.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

# The one spelling of the seeded marker: the positive checks find it in plaintext objects, the negative ones never in sealed ones.
marker="kedgr-e2e-marker-$PROJECT-$ENVN-0123456789abcdef"
# The fixture's source image stays on the daemon (setup.sh removes only the e2e tag); it reads restored volumes.
reader=127.0.0.1:15001/berthy-phase2/web:v1
head_len=48   # BERTHYE1, the 8-byte key ID and the 32-byte salt
chunk=65552   # one sealed chunk: 64 KiB of plaintext and its 16-byte tag
work=$RUN/enc-work
rm -rf "$work" && mkdir -p "$work" || { fail "make the work directory" "$work"; finish; }

key_hex() { od -An -v -tx1 "$1" | tr -d ' \n'; }
# key_id FILE: the ID Kedgr names a state key by, worked out here from the key file.
key_id() { { printf 'berthy-state-key-id\0'; cat "$1"; } | sha256sum | cut -c1-16; }
obj() { curl_local -fsS "http://$S3_LISTEN/$S3_BUCKET/$1"; }
put_file() { curl_local -fsS -o /dev/null -X PUT --data-binary @"$2" "http://$S3_LISTEN/$S3_BUCKET/$1"; }
# sidecar_of KEY: the sidecar's key, beside the object, whatever its suffix.
sidecar_of() { local k=${1%.enc}; k=${k%.gz}; k=${k%.tar}; printf '%s.json' "$k"; }
key_of() { sed -n 's/^key: //p' <<<"$1"; }
count_under() { s3_objects "$1" | jq 'length'; }
# replace_object KEY FILE: stores FILE as the object and rewrites its sidecar's size and SHA-256 to match, as anyone who can
# write to the bucket could.
replace_object() {
  local sc size sha
  sc=$(sidecar_of "$1")
  size=$(wc -c < "$2") && sha=$(sha256sum "$2" | cut -d' ' -f1) &&
    obj "$sc" | jq -c --argjson size "$size" --arg sha "$sha" '.size = $size | .sha256 = $sha' > "$work/sidecar.json" &&
    put_file "$1" "$2" && put_file "$sc" "$work/sidecar.json"
}
# set_key_id KEY ID: rewrites the sidecar of KEY to name another backup key.
set_key_id() {
  local sc
  sc=$(sidecar_of "$1")
  obj "$sc" | jq -c --arg id "$2" '.key_id = $id' > "$work/sidecar.json" && put_file "$sc" "$work/sidecar.json"
}
# vol_sums VOLUME: the SHA-256 of the seeded files in a volume, read with no network.
vol_sums() { d run --rm --network none --entrypoint sh -v "$1:/v:ro" "$reader" -c 'cd /v && sha256sum blob known' 2>&1; }
volume_exists() { d volume ls -q | grep -Fx >/dev/null -- "$1"; }
# restored_sums KEY VOLUME: vol_sums of VOLUME, only once its kedgr.restored-from label shows a restore of KEY made it, so a
# failed restore never has Docker create an unlabeled volume of that name.
restored_sums() {
  local from
  from=$(d volume inspect --format '{{index .Labels "kedgr.restored-from"}}' "$2" 2>/dev/null) || { echo "no volume $2"; return; }
  [ "$from" = "$1" ] || { echo "volume $2 is not a restore of $1 (restored-from '$from')"; return; }
  vol_sums "$2"
}
# expect_restored NAME KEY VOLUME CODE: a restore of KEY into VOLUME that exited CODE holds the seeded files. A restore that
# failed was already reported, and its volume is not read.
expect_restored() {
  [ "$4" = 0 ] || return 0
  expect_eq "$1" "$src_sums" "$(restored_sums "$2" "$3")"
}
# cmd_sums FILE: the SHA-256 of what was seeded and of /data/FILE, as two lines src= and got=, read in a run of web.
cmd_sums() {
  adm run web -- sh -c "echo src=\$(cat /data/known /data/blob | sha256sum | cut -c1-64); echo got=\$(sha256sum < /data/$1 | cut -c1-64)" 2>&1
}
# expect_cmd_restored NAME FILE: FILE in the data volume holds exactly the seeded bytes.
expect_cmd_restored() {
  local out src got
  out=$(cmd_sums "$2")
  src=$(sed -n 's/^src=\([0-9a-f]\{64\}\)$/\1/p' <<<"$out")
  got=$(sed -n 's/^got=\([0-9a-f]\{64\}\)$/\1/p' <<<"$out")
  if [ -n "$src" ] && [ "$src" = "$got" ]; then pass "$1"; else fail "$1" "src '$src' got '$got'"; detail_block "$out"; fi
}

# into_name NAME: the volume a restore of this run makes for one case, under $PROJECT-$ENVN. Each case has its own fixed name.
into_name() { printf '%s-%s-enc-%s' "$PROJECT" "$ENVN" "$1"; }
into_pattern="^$PROJECT-$ENVN-enc-[a-z0-9-]+$"
# A listing that fails proves nothing, so it fails the scenario rather than reading as an empty inventory.
volumes=$(d volume ls -q 2>&1) || { fail "list the Docker volumes" "$volumes"; finish; }
taken=$(grep -E "$into_pattern" <<<"$volumes")
[ -z "$taken" ] || { fail "the restore volume names are free" "$(tr '\n' ' ' <<<"$taken")"; finish; }

created_keys=()
cleaned=
# cleanup removes only the restored volumes whose kedgr.restored-from label names a key this run created. It runs before each
# finish, so a volume left behind fails the run; the EXIT trap is the fallback for an early exit.
cleanup() {
  [ -z "$cleaned" ] || return 0
  cleaned=1
  local v from k listed
  if ! listed=$(d volume ls -q 2>&1); then
    fail "list the Docker volumes for cleanup" "$listed"
    rm -rf "$work"
    return 0
  fi
  for v in $(grep -E "$into_pattern" <<<"$listed"); do
    from=$(d volume inspect --format '{{index .Labels "kedgr.restored-from"}}' "$v" 2>&1) || { fail "inspect $v for cleanup" "$from"; continue; }
    for k in "${created_keys[@]}"; do
      if [ "$from" = "$k" ]; then d volume rm "$v" >/dev/null 2>&1 || fail "clean up $v" "it could not be removed"; break; fi
    done
  done
  rm -rf "$work"
}
trap cleanup EXIT

manifest() {
  cat <<YML
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        volumes: ["data:/data"]
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
destinations:
  offsite:
    type: s3
    endpoint: http://$S3_LISTEN
    bucket: $S3_BUCKET
    access_key_secret: S3_ACCESS_KEY
    secret_key_secret: S3_SECRET_KEY
state_backup:
  destination: offsite
backups:
  vol:
    app: web
    volume: data
    destination: offsite
$( [ "${1:-}" = encrypt ] && echo "    encrypt: true" )
  cmd:
    app: web
    role: main
    command: ["sh", "-c", "cat /data/known /data/blob"]
    destination: offsite
$( [ "${1:-}" = encrypt ] && echo "    encrypt: true" )
YML
}

old_key_hex=$(key_hex "$RUN/state.key")
old_id=$(key_id "$RUN/state.key")
manifest | write_manifest
printf 'AKIAE2ETESTACCESS' | adm secret set S3_ACCESS_KEY >/dev/null 2>&1
printf 'e2e-test-secret-key-0123456789' | adm secret set S3_SECRET_KEY >/dev/null 2>&1
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy web with plaintext backups" 0 "$code" "$out"

# a. Seed 200 KiB of random data and the marker, so each compressed stream spans more than three sealed chunks.
out=$(adm run web -- sh -c "dd if=/dev/urandom of=/data/blob bs=1024 count=200 status=none && printf '%s' '$marker' > /data/known" 2>&1); code=$?
expect_code "seed the data volume" 0 "$code" "$out"

# b. Plaintext backups: gzip that holds the marker.
out=$(adm backup run vol 2>&1); code=$?
expect_code "plaintext volume backup" 0 "$code" "$out"
plain_vol=$(key_of "$out")
out=$(adm backup run cmd 2>&1); code=$?
expect_code "plaintext command backup" 0 "$code" "$out"
plain_cmd=$(key_of "$out")
created_keys+=("$plain_vol" "$plain_cmd")
[[ $plain_vol == "$PROJECT/$ENVN/web/data/vol/"*.tar.gz ]] && pass "the plaintext volume key ends .tar.gz" || fail "the plaintext volume key ends .tar.gz" "got '$plain_vol'"
[[ $plain_cmd == "$PROJECT/$ENVN/web/command/cmd/"*.gz && $plain_cmd != *.tar.gz ]] && pass "the plaintext command key ends .gz" || fail "the plaintext command key ends .gz" "got '$plain_cmd'"
for k in "$plain_vol" "$plain_cmd"; do
  n=$(obj "$k" | gzip -dc | grep -a -c -F -- "$marker")
  [ "${n:-0}" -ge 1 ] && pass "the plaintext object $k holds the marker" || fail "the plaintext object $k holds the marker" "count '$n'"
done
src_volume=$(obj "$(sidecar_of "$plain_vol")" | jq -r '.docker_volume')
src_sums=$(vol_sums "$src_volume")
[ "$(grep -cE '^[0-9a-f]{64}  (blob|known)$' <<<"$src_sums")" = 2 ] && pass "the source volume's files are read" || { fail "the source volume's files are read" "volume '$src_volume'"; detail_block "$src_sums"; }

# c. encrypt: true on both backups is a change the release diff names, and a deploy records it.
manifest encrypt | write_manifest
out=$(adm deploy web --version v1 --dry-run --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy --dry-run with encrypt" 0 "$code" "$out"
expect_contains "the diff names the volume backup's change" "$out" "~ vol encrypt false -> true"
expect_contains "the diff names the command backup's change" "$out" "~ cmd encrypt false -> true"
expect_not_contains "it is not the same release" "$out" "no changes: the same release would be recorded"
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy web with sealed backups" 0 "$code" "$out"

# d. Sealed backups: BERTHYE1, not gzip, no marker, more than three chunks, and the state key's ID in the sidecar.
out=$(adm backup run vol 2>&1); code=$?
expect_code "sealed volume backup" 0 "$code" "$out"
enc_vol=$(key_of "$out")
out=$(adm backup run cmd 2>&1); code=$?
expect_code "sealed command backup" 0 "$code" "$out"
enc_cmd=$(key_of "$out")
created_keys+=("$enc_vol" "$enc_cmd")
[[ $enc_vol == "$PROJECT/$ENVN/web/data/vol/"*.tar.gz.enc ]] && pass "the sealed volume key ends .tar.gz.enc" || fail "the sealed volume key ends .tar.gz.enc" "got '$enc_vol'"
[[ $enc_cmd == "$PROJECT/$ENVN/web/command/cmd/"*.gz.enc && $enc_cmd != *.tar.gz.enc ]] && pass "the sealed command key ends .gz.enc" || fail "the sealed command key ends .gz.enc" "got '$enc_cmd'"
for k in "$enc_vol" "$enc_cmd"; do
  f=$work/$(basename "$k")
  obj "$k" > "$f" || fail "download $k" "GET failed"
  expect_eq "$k starts with BERTHYE1" "BERTHYE1" "$(head -c 8 "$f")"
  gzip -t < "$f" >/dev/null 2>&1 && fail "$k is not gzip" "gzip -t accepted it" || pass "$k is not gzip"
  expect_eq "$k does not hold the marker" "0" "$(grep -a -c -F -- "$marker" < "$f")"
  len=$(wc -c < "$f")
  chunks=$(( (len - head_len + chunk - 1) / chunk ))
  [ "$chunks" -ge 3 ] && pass "$k spans $chunks sealed chunks" || fail "$k spans at least 3 sealed chunks" "$len bytes"
  expect_eq "the sidecar of $k names the state key" "$old_id" "$(obj "$(sidecar_of "$k")" | jq -r '.key_id')"
done
cp "$work/$(basename "$enc_vol")" "$work/vol.orig" && cp "$work/$(basename "$enc_cmd")" "$work/cmd.orig"

# e. The sealed backups restore to the seeded bytes.
into=$(into_name sealed)
out=$(adm restore "$enc_vol" --into "$into" 2>&1); code=$?
expect_code "restore --into of the sealed volume backup" 0 "$code" "$out"
expect_restored "the restored volume holds the seeded files" "$enc_vol" "$into" "$code"
out=$(adm restore "$enc_cmd" --exec web --role main -- sh -c 'cat > /data/from-enc' 2>&1); code=$?
expect_code "restore --exec of the sealed command backup" 0 "$code" "$out"
expect_cmd_restored "the command was fed the seeded bytes" from-enc

# f. The plaintext backups taken before encrypt still restore.
into=$(into_name plain)
out=$(adm restore "$plain_vol" --into "$into" 2>&1); code=$?
expect_code "restore --into of the plaintext volume backup" 0 "$code" "$out"
expect_restored "the plaintext restore holds the seeded files" "$plain_vol" "$into" "$code"
out=$(adm restore "$plain_cmd" --exec web --role main -- sh -c 'cat > /data/from-plain' 2>&1); code=$?
expect_code "restore --exec of the plaintext command backup" 0 "$code" "$out"
expect_cmd_restored "the command was fed the plaintext backup" from-plain

# g. After key rotate and a state snapshot, which drops the previous key file, the pre-rotation backup still restores.
out=$(adm key rotate 2>&1); code=$?
expect_code "key rotate" 0 "$code" "$out"
new_id=$(key_id "$RUN/state.key")
[ "$new_id" != "$old_id" ] && pass "the state key changed" || fail "the state key changed" "still $old_id"
out=$(adm state-backup 2>&1); code=$?
expect_code "state-backup after the rotation" 0 "$code" "$out"
snap=$(key_of "$out")
# The agent records the snapshot's run before it forgets the previous key, so the CLI can return before the file is gone.
if wait_for "the previous key file's removal" test ! -e "$RUN/state.key.prev"; then
  pass "the snapshot removed the previous key file"
else
  fail "the snapshot removed the previous key file" "state.key.prev exists"
fi
out=$(adm backup run vol 2>&1); code=$?
expect_code "sealed volume backup after the rotation" 0 "$code" "$out"
new_vol=$(key_of "$out")
created_keys+=("$new_vol")
expect_eq "the new backup names the new key" "$new_id" "$(obj "$(sidecar_of "$new_vol")" | jq -r '.key_id')"
into=$(into_name rotated)
out=$(adm restore "$enc_vol" --into "$into" 2>&1); code=$?
expect_code "the pre-rotation sealed backup restores" 0 "$code" "$out"
expect_restored "it holds the seeded files" "$enc_vol" "$into" "$code"

# g2. A state rebuilt from that snapshot with only the current key still restores the pre-rotation backup.
[[ $snap == "$PROJECT/$ENVN/"*.db ]] && grep -qF "\"$snap\"" <<<"$(s3_objects "$PROJECT/$ENVN/")" && pass "the snapshot is stored: $snap" || fail "the snapshot is stored" "key '$snap'"
if [ -e "$RUN/state.live" ]; then
  fail "move the live state aside" "$RUN/state.live exists"
else
  stop_agent
  mv "$RUN/state" "$RUN/state.live"
  out=$(KEDGR_S3_ACCESS_KEY=AKIAE2ETESTACCESS KEDGR_S3_SECRET_KEY=e2e-test-secret-key-0123456789 \
    "$BIN" state-restore --project "$PROJECT" --endpoint "http://$S3_LISTEN" --bucket "$S3_BUCKET" \
    --object "$snap" --out "$RUN/state" --key-file "$RUN/state.key" 2>&1); code=$?
  expect_code "state-restore from the snapshot with the current key" 0 "$code" "$out"
  if [ "$code" != 0 ]; then
    # The live state stays in state.live for teardown, and the agent stays stopped.
    cleanup
    finish
  fi
  if start_agent >/dev/null 2>&1; then
    pass "the agent starts on the restored state"
    rm -rf "$RUN/state.live"
    into=$(into_name rebuilt)
    out=$(adm restore "$enc_vol" --into "$into" 2>&1); code=$?
    expect_code "the pre-rotation backup restores from the rebuilt state" 0 "$code" "$out"
    expect_restored "it holds the seeded files" "$enc_vol" "$into" "$code"
  else
    # The live state stays in state.live for teardown, and the agent stays stopped.
    fail "the agent starts on the restored state" "$(tail -n 5 "$LOG/agent.log" 2>/dev/null)"
    cleanup
    finish
  fi
fi

# h. A sidecar that names the other held key does not decrypt; one that names a key the agent does not hold is refused early.
set_key_id "$new_vol" "$old_id" || fail "rewrite the sidecar's key_id" "PUT failed"
into=$(into_name wrong-key)
out=$(adm restore "$new_vol" --into "$into" 2>&1); code=$?
expect_code "a backup under the wrong key fails" 1 "$code" "$out"
expect_contains "it could not be decrypted" "$out" "backup could not be decrypted"
volume_exists "$into" && fail "no volume is left" "$into exists" || pass "no volume is left"
set_key_id "$new_vol" 0000000000000000 || fail "rewrite the sidecar's key_id" "PUT failed"
out=$(adm restore "$new_vol" --into "$(into_name unheld-key)" --dry-run 2>&1); code=$?
expect_code "a backup of a key the agent does not hold is refused at --dry-run" 1 "$code" "$out"
expect_contains "the refusal names the key" "$out" "backup key unavailable"

# i. Ciphertext altered or cut, with the sidecar rewritten to match, never restores.
flip() {
  local b
  b=$(od -An -tu1 -j "$2" -N1 "$1" | tr -d ' ')
  printf "$(printf '\\%03o' $((b ^ 1)))" | dd of="$1" bs=1 seek="$2" conv=notrunc status=none
}
n_cmd=$(( ($(wc -c < "$work/cmd.orig") - head_len + chunk - 1) / chunk ))
n_vol=$(( ($(wc -c < "$work/vol.orig") - head_len + chunk - 1) / chunk ))
cp "$work/cmd.orig" "$work/edit" && flip "$work/edit" $((head_len + chunk + 100))
cmp -s "$work/edit" "$work/cmd.orig" && fail "the command object is altered" "unchanged" || pass "the command object is altered"
head -c $((head_len + (n_cmd - 1) * chunk)) "$work/cmd.orig" > "$work/cut"
for f in edit cut; do
  replace_object "$enc_cmd" "$work/$f" || fail "store the $f command object" "PUT failed"
  out=$(adm restore "$enc_cmd" --exec web --role main -- sh -c 'cat > /data/fed' 2>&1); code=$?
  expect_code "a $f sealed command backup fails" 1 "$code" "$out"
  expect_contains "the $f command backup could not be decrypted" "$out" "backup could not be decrypted"
  out=$(adm run web -- sh -c 'test -e /data/fed && echo fed=yes || echo fed=no' 2>&1)
  expect_contains "the command never ran for the $f backup" "$out" "fed=no"
done
cp "$work/vol.orig" "$work/edit" && flip "$work/edit" $((head_len + chunk + 100))
head -c $((head_len + (n_vol - 1) * chunk)) "$work/vol.orig" > "$work/cut"
head -c $((head_len + chunk + 1000)) "$work/vol.orig" > "$work/mid"
for f in edit cut mid; do
  replace_object "$enc_vol" "$work/$f" || fail "store the $f volume object" "PUT failed"
  into=$(into_name "$f")
  out=$(adm restore "$enc_vol" --into "$into" 2>&1); code=$?
  expect_code "a $f sealed volume backup fails" 1 "$code" "$out"
  expect_contains "the $f volume backup could not be decrypted" "$out" "backup could not be decrypted"
  volume_exists "$into" && fail "no volume is left after the $f backup" "$into exists" || pass "no volume is left after the $f backup"
done

# j. A refused upload leaves no listed backup and no new object. The archive's part 1 is the first UploadPart after arming.
before_list=$(adm backup list --backup vol 2>&1)
before_count=$(count_under "$PROJECT/$ENVN/web/data/vol/")
status=$(curl_local -o /dev/null -w '%{http_code}' -X POST --data-binary '{"op":"UploadPart","status":403}' "http://$S3_LISTEN/_fake/fail")
expect_eq "arm the UploadPart refusal" "204" "$status"
out=$(adm backup run vol 2>&1); code=$?
expect_code "a refused upload fails the backup" 1 "$code" "$out"
expect_contains "the failure is the upload" "$out" "upload failed"
expect_eq "the listing is unchanged" "$before_list" "$(adm backup list --backup vol 2>&1)"
expect_eq "no object was added" "$before_count" "$(count_under "$PROJECT/$ENVN/web/data/vol/")"
curl_local -fsS -o /dev/null -X DELETE "http://$S3_LISTEN/_fake/fail" || fail "clear the injected refusal" "fake S3 did not answer"

# k. Neither state key ever reaches the agent log.
expect_eq "the old state key is not in the agent log" "0" "$(grep -c -F -- "$old_key_hex" "$LOG/agent.log")"
expect_eq "the new state key is not in the agent log" "0" "$(grep -c -F -- "$(key_hex "$RUN/state.key")" "$LOG/agent.log")"

cleanup
finish
