#!/bin/bash
# A Compose volume with a relative bind device (o: bind, device: ./data) resolves inside the server's Compose directory,
# which every deploy replaces. The plan refuses it with the admin token too, the deploy creates no volume or container,
# and switching to a plain named volume deploys cleanly. An existing project volume bound inside the Compose directory
# also refuses a deploy whether the incoming Compose file switches to a new named volume or keeps the same name without
# driver options, keeping data under the old device intact. A file Kedgr did not write in the project's directory refuses the
# next deploy before it changes anything, until the file is moved out.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
project="$PROJECT-$ENVN-db"
volume="${project}_data"
refusal="volume data binds a path inside the server's Compose directory; use a named volume or a path outside it"

run_nonce=$(openssl rand -hex 4)
legacy_project="$PROJECT-$ENVN-legacy-${FIXTURE_ID:0:8}-$run_nonce"
legacy_owner="${FIXTURE_ID}.${run_nonce}"
legacy_volume="${legacy_project}_data"
legacy_volume_v2="${legacy_project}_data_v2"
legacy_dir="$RUN/state/compose/$legacy_project"
legacy_refusal="volume $legacy_volume binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first"
created_legacy=

cleanup_legacy_volume() {
  if [ -n "$created_legacy" ] && [ "$(d volume inspect -f '{{index .Labels "kedgr.e2e.fixture"}}' "$created_legacy" 2>/dev/null || true)" = "$legacy_owner" ]; then
    d volume rm "$created_legacy" >/dev/null 2>&1 || true
  fi
}
trap cleanup_legacy_volume EXIT

refuse_existing_volume "$volume" || exit 1
refuse_existing_volume "$legacy_volume" || exit 1
refuse_existing_volume "$legacy_volume_v2" || exit 1
pass "the fixture starts without the scenario's volumes"

write_manifest <<YML
project: $PROJECT
network: $NETWORK
apps:
  db:
    kind: compose
    file: compose.yml
  legacy:
    kind: compose
    file: compose-legacy.yml
    project_name: $legacy_project
YML
write_compose() {
  local file=$1 mode=$2 vol=${3:-data}
  cat > "$file" <<YML
services:
  db:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    entrypoint: ["sleep", "3600"]
    volumes: ["$vol:/data"]
volumes:
YML
  if [ "$mode" = relative ]; then
    cat >> "$file" <<'YML'
  data:
    driver: local
    driver_opts:
      type: none
      o: bind
      device: ./data
YML
  else
    cat >> "$file" <<YML
  $vol: {}
YML
  fi
}

write_compose "$MAN/compose.yml" relative
write_compose "$MAN/compose-legacy.yml" named data_v2

out=$(adm deploy db --manifest-dir "$MAN" --dry-run 2>&1); code=$?
expect_code "dry run with relative bind device exits 0" 0 "$code" "$out"
expect_contains "dry run prints the volume device blocker" "$out" "$refusal"

out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
if [ "$code" -ne 0 ]; then pass "deploy with relative bind device exits non-zero"; else fail "deploy with relative bind device exits non-zero" "exit 0"; detail_block "$out"; fi
expect_contains "deploy prints the volume device refusal" "$out" "$refusal"

vols=$(d volume ls --format '{{.Name}}' 2>&1); code=$?
expect_code "list Docker volumes after refused deploy" 0 "$code" "$vols"
if grep -Fxq -- "$volume" <<<"$vols"; then
  fail "refused deploy created no named volume" "found $volume"
else
  pass "refused deploy created no named volume"
fi
proj_vols=$(d volume ls -q --filter "label=com.docker.compose.project=$project" 2>&1); code=$?
expect_code "list project volumes after refused deploy" 0 "$code" "$proj_vols"
expect_eq "refused deploy created no project volume" "" "$proj_vols"
proj_ctrs=$(d ps -aq --filter "label=com.docker.compose.project=$project" 2>&1); code=$?
expect_code "list project containers after refused deploy" 0 "$code" "$proj_ctrs"
expect_eq "refused deploy created no project container" "" "$proj_ctrs"

write_compose "$MAN/compose.yml" named
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "switching to a named volume deploys cleanly" 0 "$code" "$out"
vols=$(d volume ls --format '{{.Name}}' 2>&1); code=$?
expect_code "list Docker volumes after named deploy" 0 "$code" "$vols"
if grep -Fxq -- "$volume" <<<"$vols"; then
  pass "named deploy created the volume"
else
  fail "named deploy created the volume" "missing $volume"
fi
running=$(d ps --filter status=running --filter "label=com.docker.compose.project=$project" --format '{{.Label "com.docker.compose.service"}}' 2>&1); code=$?
expect_code "list running project containers after named deploy" 0 "$code" "$running"
expect_eq "named deploy started the db container" "db" "$running"

# A file in the project's directory that Kedgr did not write. The changed label would recreate the container.
project_dir="$RUN/state/compose/$project"
foreign_refusal="project directory $project_dir holds files Kedgr did not write; move them out, then deploy again"
before=$(d ps -q --no-trunc --filter "label=com.docker.compose.project=$project" 2>&1); code=$?
expect_code "list the db container before the foreign file" 0 "$code" "$before"
if [[ ! $before =~ ^[0-9a-f]{64}$ ]]; then fail "exactly one db container runs" "got: $before"; exit 1; fi
mkdir -p "$project_dir/data" && printf '%s\n' "keep-me" > "$project_dir/data/marker.txt" || exit 1
sed -i 's/^    volumes: /    labels: {changed: "yes"}\n&/' "$MAN/compose.yml" || exit 1

out=$(adm deploy db --manifest-dir "$MAN" --dry-run 2>&1); code=$?
expect_code "dry run with a foreign file exits 0" 0 "$code" "$out"
expect_contains "dry run prints the foreign file blocker" "$out" "$foreign_refusal"

out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy over a foreign file exits 1" 1 "$code" "$out"
expect_contains "deploy prints the foreign file refusal" "$out" "$foreign_refusal"
after=$(d ps -q --no-trunc --filter "label=com.docker.compose.project=$project" 2>&1); code=$?
expect_code "list the db container after the refused deploy" 0 "$code" "$after"
expect_eq "refused deploy kept the db container" "$before" "$after"
expect_eq "refused deploy kept the foreign file" "keep-me" "$(cat "$project_dir/data/marker.txt" 2>&1)"

mv "$project_dir/data" "$RUN/moved-data" || exit 1
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy succeeds once the foreign file is moved out" 0 "$code" "$out"
after=$(d ps -q --no-trunc --filter "label=com.docker.compose.project=$project" 2>&1); code=$?
expect_code "list the db container after the deploy" 0 "$code" "$after"
if [[ $after =~ ^[0-9a-f]{64}$ ]] && [ "$after" != "$before" ]; then
  pass "the deploy recreated the db container"
else
  fail "the deploy recreated the db container" "before $before, after $after"
fi

# Legacy volume created the way a pre-fix release or hand creation (no Compose config-hash label) would have: a Docker
# local bind volume whose device sits inside the run-unique legacy Compose directory and carries this run's ownership
# label. Recording the run-unique Compose project first keeps purge_fixture's cleanup selector run-specific.
record_deploy "$PROJECT" "$ENVN" legacy --manifest-dir "$MAN" || exit 1
mkdir -p "$legacy_dir/data" || exit 1
printf '%s\n' "keep-me" > "$legacy_dir/data/marker.txt" || exit 1
out=$(d volume create \
  --driver local \
  --opt type=none \
  --opt o=bind \
  --opt "device=$legacy_dir/data" \
  --label "com.docker.compose.project=$legacy_project" \
  --label "com.docker.compose.volume=data" \
  --label "kedgr.e2e.fixture=$legacy_owner" \
  "$legacy_volume" 2>&1); code=$?
expect_code "create legacy project volume bound inside Compose directory" 0 "$code" "$out"
if [ "$code" -eq 0 ]; then
  created_legacy=$legacy_volume
fi
got_owner=$(d volume inspect -f '{{index .Labels "kedgr.e2e.fixture"}}' "$legacy_volume" 2>&1); code=$?
expect_code "inspect legacy volume ownership label" 0 "$code" "$got_owner"
expect_eq "legacy volume carries this run's ownership label" "$legacy_owner" "$got_owner"

# Case A: incoming Compose file switches to a new named volume (data_v2).
out=$(adm deploy legacy --manifest-dir "$MAN" --dry-run 2>&1); code=$?
expect_code "dry run switching away from legacy bind volume exits 0" 0 "$code" "$out"
expect_contains "dry run prints the existing-volume blocker" "$out" "$legacy_refusal"

out=$(adm deploy legacy --manifest-dir "$MAN" 2>&1); code=$?
if [ "$code" -ne 0 ]; then pass "deploy switching away from legacy bind volume exits non-zero"; else fail "deploy switching away from legacy bind volume exits non-zero" "exit 0"; detail_block "$out"; fi
expect_contains "deploy prints the existing-volume refusal" "$out" "$legacy_refusal"

if [ -f "$legacy_dir/data/marker.txt" ]; then
  expect_eq "marker file inside legacy Compose directory survives switch" "keep-me" "$(cat "$legacy_dir/data/marker.txt")"
else
  fail "marker file inside legacy Compose directory survives switch" "missing $legacy_dir/data/marker.txt"
fi
legacy_ctrs=$(d ps -aq --filter "label=com.docker.compose.project=$legacy_project" 2>&1); code=$?
expect_code "list legacy project containers after refused switch" 0 "$code" "$legacy_ctrs"
expect_eq "refused legacy switch created no container" "" "$legacy_ctrs"
vols=$(d volume ls --format '{{.Name}}' 2>&1); code=$?
expect_code "list Docker volumes after refused legacy switch" 0 "$code" "$vols"
if grep -Fxq -- "$legacy_volume_v2" <<<"$vols"; then
  fail "refused legacy switch created no new volume" "found $legacy_volume_v2"
else
  pass "refused legacy switch created no new volume"
fi

# Case B: incoming Compose file keeps the same volume name (data) without driver_opts (no config-hash label on live volume).
write_compose "$MAN/compose-legacy.yml" named data
out=$(adm deploy legacy --manifest-dir "$MAN" --dry-run 2>&1); code=$?
expect_code "dry run keeping legacy volume name without driver_opts exits 0" 0 "$code" "$out"
expect_contains "dry run prints the existing-volume blocker for same-name plain volume" "$out" "$legacy_refusal"

out=$(adm deploy legacy --manifest-dir "$MAN" 2>&1); code=$?
if [ "$code" -ne 0 ]; then pass "deploy keeping legacy volume name without driver_opts exits non-zero"; else fail "deploy keeping legacy volume name without driver_opts exits non-zero" "exit 0"; detail_block "$out"; fi
expect_contains "deploy prints the existing-volume refusal for same-name plain volume" "$out" "$legacy_refusal"

if [ -f "$legacy_dir/data/marker.txt" ]; then
  expect_eq "marker file inside legacy Compose directory survives same-name deploy" "keep-me" "$(cat "$legacy_dir/data/marker.txt")"
else
  fail "marker file inside legacy Compose directory survives same-name deploy" "missing $legacy_dir/data/marker.txt"
fi
legacy_ctrs=$(d ps -aq --filter "label=com.docker.compose.project=$legacy_project" 2>&1); code=$?
expect_code "list legacy project containers after refused same-name deploy" 0 "$code" "$legacy_ctrs"
expect_eq "refused same-name legacy deploy created no container" "" "$legacy_ctrs"
finish
