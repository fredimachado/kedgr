#!/bin/bash
# Three hosted environments keep their workloads, state and retained images separate.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
P2=$PROJECT-two
EB=${ENVN}b
add_environment "$P2" "$ENVN" || exit 1
add_environment "$PROJECT" "$EB" || exit 1

# The shared source v1 also runs outside this fixture. Make a distinct v1 so the host-wide check is meaningful.
printf 'FROM %s/e2e/web@%s\nLABEL kedgr-e2e-version=v1-projects\nSTOPSIGNAL SIGTERM\n' "$REG" "$WEB_V1_DIGEST" > "$RUN/Dockerfile-v1"
d build -t "$REG/e2e/web:v1" -f "$RUN/Dockerfile-v1" "$RUN" >/dev/null || exit 1
d push "$REG/e2e/web:v1" >/dev/null || exit 1
WEB_V1_DIGEST=$(d image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$REG/e2e/web:v1" | sed -n "s#^$REG/e2e/web@##p" | sed -n '1p')
d rmi "$REG/e2e/web:v1" >/dev/null || exit 1
if d image inspect "$REG/e2e/web@$WEB_V1_DIGEST" >/dev/null 2>&1; then
  fail 'v1 starts absent from Docker' 'v1 is already present'
else
  pass 'v1 starts absent from Docker'
fi
# Give v3 a distinct digest, so neither current nor previous service spec holds v1.
printf 'FROM %s/e2e/web@%s\nLABEL kedgr-e2e-version=v3\nSTOPSIGNAL SIGTERM\n' "$REG" "$WEB_V2_DIGEST" > "$RUN/Dockerfile-v3"
d build -t "$REG/e2e/web:v3" -f "$RUN/Dockerfile-v3" "$RUN" >/dev/null || exit 1
d push "$REG/e2e/web:v3" >/dev/null || exit 1
for pair in "$PROJECT $ENVN" "$P2 $ENVN" "$PROJECT $EB"; do
  read -r p e <<< "$pair"
  dir=$(env_dir "$p" "$e")
  cat > "$dir/kedgr.yml" <<YML
project: $p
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
          retries: 3
  db:
    kind: compose
    file: compose.yml
jobs:
  hold:
    app: web
    timeout: 5m
    command: ["sh", "-c", "trap 'exit 1' TERM; touch /data/ready; while [ ! -e /data/go ]; do sleep 1 & wait \$!; done"]
destinations:
  offsite:
    type: s3
    endpoint: http://$S3_LISTEN
    bucket: $S3_BUCKET
    access_key_secret: S3_ACCESS_KEY
    secret_key_secret: S3_SECRET_KEY
backups:
  data:
    app: web
    volume: data
    destination: offsite
    prefix: shared
    retention:
      keep: 1
YML
  cat > "$dir/compose.yml" <<YML
services:
  db:
    image: $REG/e2e/web@$WEB_V2_DIGEST
    entrypoint: ["sleep", "3600"]
    volumes: ["pgdata:/data"]
volumes:
  pgdata: {}
YML
  refuse_existing_volume "$p-$e-db_pgdata" || exit 1
  for app in web db; do
    args=(); [ "$app" = web ] && args=(--version v1)
    out=$(env_cmd "$p" "$e" deploy "$app" "${args[@]}" 2>&1); code=$?
    expect_code "deploy $p/$e $app" 0 "$code" "$out"
    if [ "$p/$e/$app" = "$PROJECT/$ENVN/web" ]; then
      acquired=$(python3 - "$RUN/state/state.db" "$ENVN" "$REG/e2e/web@$WEB_V1_DIGEST" <<'PY'
import sqlite3, sys
with sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True) as db:
    row = db.execute('SELECT image_id FROM acquired_images WHERE environment=? AND ref=?', sys.argv[2:]).fetchone()
    print(row[0] if row else '')
PY
); code=$?
      expect_code 'read first environment image provenance' 0 "$code" "$acquired"
      image_id=$(d image inspect --format '{{.Id}}' "$REG/e2e/web@$WEB_V1_DIGEST" 2>&1); code=$?
      expect_code 'v1 is present after first deploy' 0 "$code" "$image_id"
      [ -n "$acquired" ] && expect_eq 'first environment recorded pulling v1' "$image_id" "$acquired" || fail 'first environment recorded pulling v1' 'no acquisition record'
    fi
  done
done
# A sample may include unclaimed containers, but must include ours and exclude both peers.
stats_ids_match() {
  jq -e --argjson owned "$1" --argjson foreign "$2" '
    (.containers | map(.id)) as $ids |
    .containers_fresh == true and ($ids | length > 0) and
    ([$owned[] | select(. as $id | $ids | index($id) == null)] | length == 0) and
    ([$foreign[] | select(. as $id | $ids | index($id) != null)] | length == 0)
  ' >/dev/null
}
owned_fixture='["web","db"]'
foreign_fixture='["foreign-web","foreign-db"]'
printf '%s' '{"containers_fresh":true,"containers":[{"id":"web"},{"id":"db"},{"id":"unclaimed"}]}' | stats_ids_match "$owned_fixture" "$foreign_fixture"
expect_code 'stats assertion permits unclaimed containers' 0 "$?"
printf '%s' '{"containers_fresh":true,"containers":[]}' | stats_ids_match "$owned_fixture" "$foreign_fixture"
expect_code 'stats assertion rejects an empty sample' 1 "$?"
printf '%s' '{"containers_fresh":true,"containers":[{"id":"web"},{"id":"db"},{"id":"foreign-db"}]}' | stats_ids_match "$owned_fixture" "$foreign_fixture"
expect_code 'stats assertion rejects a peer container' 1 "$?"
printf '%s' '{"containers_fresh":true,"containers":[{"id":"web"}]}' | stats_ids_match "$owned_fixture" "$foreign_fixture"
expect_code 'stats assertion rejects a missing owned container' 1 "$?"
# Workload names and storage are scoped to the pair.
for pair in "$PROJECT $ENVN" "$P2 $ENVN" "$PROJECT $EB"; do
  read -r p e <<< "$pair"
  d service inspect "$p-$e-web-main" >/dev/null 2>&1; expect_code "service $p/$e" 0 "$?"
  d network inspect "$p-$e" >/dev/null 2>&1; expect_code "network $p/$e" 0 "$?"
  d volume inspect "${p}-${e}_data" >/dev/null 2>&1; expect_code "volume $p/$e" 0 "$?"
  ids=$(d ps -q --filter "label=com.docker.compose.project=$p-$e-db")
  [ -n "$ids" ] && pass "Compose $p/$e" || fail "Compose $p/$e" "no container"
  out=$(env_cmd "$p" "$e" ps --json 2>&1); code=$?
  expect_code "ps $p/$e" 0 "$code" "$out"
  names=$(printf '%s' "$out" | jq -r '.[].ref.name' 2>&1); code=$?
  expect_code "parse ps names $p/$e" 0 "$code" "$names"
  grep -Fxq web <<<"$names" && pass "ps lists web $p/$e" || fail "ps lists web $p/$e" "$names"
  grep -Fxq "$p-$e-db" <<<"$names" && pass "ps lists db $p/$e" || fail "ps lists db $p/$e" "$names"
  for other in "$PROJECT $ENVN" "$P2 $ENVN" "$PROJECT $EB"; do
    read -r op oe <<< "$other"
    [ "$p/$e" = "$op/$oe" ] && continue
    expect_not_contains "ps $p/$e excludes $op/$oe" "$names" "$op-$oe-db"
    expect_not_contains "ps $p/$e excludes $op/$oe web service" "$names" "$op-$oe-web-main"
  done
  webid=$(d ps --no-trunc -q --filter "label=com.docker.swarm.service.name=$p-$e-web-main"); code=$?
  expect_code "list web task $p/$e" 0 "$code" "$webid"
  dbid=$(d ps --no-trunc -q --filter "label=com.docker.compose.project=$p-$e-db"); code=$?
  expect_code "list db container $p/$e" 0 "$code" "$dbid"
  [ -n "$webid" ] && [ -n "$dbid" ] && [ "$(printf '%s\n%s\n' "$webid" "$dbid" | wc -l)" -eq 2 ] || fail "two containers exist $p/$e" "web=$webid db=$dbid"
  expected=$(printf '%s\n%s\n' "$webid" "$dbid" | jq -R -s 'split("\n") | map(select(length > 0))')
  foreign_ids=''
  for other in "$PROJECT $ENVN" "$P2 $ENVN" "$PROJECT $EB"; do
    read -r op oe <<< "$other"
    [ "$p/$e" = "$op/$oe" ] && continue
    other_web=$(d ps --no-trunc -q --filter "label=com.docker.swarm.service.name=$op-$oe-web-main"); code=$?
    expect_code "list peer web task $op/$oe" 0 "$code" "$other_web"
    other_db=$(d ps --no-trunc -q --filter "label=com.docker.compose.project=$op-$oe-db"); code=$?
    expect_code "list peer db container $op/$oe" 0 "$code" "$other_db"
    [ -n "$other_web" ] && [ -n "$other_db" ] || fail "peer containers exist $op/$oe" "web=$other_web db=$other_db"
    foreign_ids+="$(printf '%s\n%s\n' "$other_web" "$other_db")"$'\n'
  done
  foreign=$(printf '%s' "$foreign_ids" | jq -R -s 'split("\n") | map(select(length > 0))')
  stats_match() {
    env_cmd "$p" "$e" stats --json 2>/dev/null | stats_ids_match "$expected" "$foreign"
  }
  matched=false
  for i in $(seq 1 120); do
    if stats_match; then matched=true; break; fi
    sleep 0.5
  done
  if "$matched"; then pass "stats contains owned and excludes peer containers $p/$e"; else
    out=$(env_cmd "$p" "$e" stats --json 2>&1); fail "stats contains owned and excludes peer containers $p/$e" "$out"
  fi
  out=$(env_cmd "$p" "$e" history web 2>&1); expect_contains "history $p/$e" "$out" "$WEB_V1_DIGEST"
done
# Two environments of one project share a bucket and the same explicit prefix; each keeps its own archive.
for e in "$ENVN" "$EB"; do
  printf 'AKIAE2ETESTACCESS' | env_cmd "$PROJECT" "$e" secret set S3_ACCESS_KEY >/dev/null 2>&1
  printf 'e2e-test-secret-key-0123456789' | env_cmd "$PROJECT" "$e" secret set S3_SECRET_KEY >/dev/null 2>&1
  for n in 1 2; do
    out=$(env_cmd "$PROJECT" "$e" backup run data 2>&1); code=$?
    expect_code "backup data $PROJECT/$e #$n" 0 "$code" "$out"
  done
done
for e in "$ENVN" "$EB"; do
  objects=$(s3_objects "$PROJECT/$e/")
  archives=$(grep -o '"key":"[^"]*\.tar\.gz"' <<<"$objects" | wc -l)
  expect_eq "one archive under $PROJECT/$e/" "1" "$archives"
  expect_contains "archive key is scoped $PROJECT/$e" "$objects" "$PROJECT/$e/shared/data/"
done
out=$(env_cmd "$PROJECT" "$EB" logs "$P2-$ENVN-web-main" 2>&1); code=$?
expect_code 'another environment service logs are refused' 1 "$code" "$out"
out=$(env_cmd "$PROJECT" "$ENVN" run web -- sh -c 'echo x > /data/f' 2>&1); expect_code 'write first volume' 0 "$?" "$out"
out=$(env_cmd "$PROJECT" "$EB" run web -- sh -c 'test ! -e /data/f' 2>&1); expect_code 'second volume is separate' 0 "$?" "$out"
out=$(printf secret | env_cmd "$PROJECT" "$ENVN" secret set A_ONLY 2>&1); code=$?
expect_code 'set first environment secret' 0 "$code" "$out"
out=$(env_cmd "$PROJECT" "$ENVN" secret list 2>&1); code=$?
expect_code 'list first environment secrets' 0 "$code" "$out"
expect_contains 'first environment lists its secret' "$out" A_ONLY
for pair in "$P2 $ENVN" "$PROJECT $EB"; do
  read -r p e <<< "$pair"
  out=$(env_cmd "$p" "$e" secret list 2>&1); code=$?
  expect_code "list secrets $p/$e" 0 "$code" "$out"
  expect_not_contains "secret isolated in $p/$e" "$out" A_ONLY
done
for pair in "$P2 $ENVN" "$PROJECT $EB"; do
  read -r p e <<< "$pair"
  status=$(curl_local -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEDGR_ADMIN_TOKEN" "http://$AGENT_LISTEN/v1/projects/$p/environments/$e/agent")
  expect_eq "token isolated from $p/$e" 401 "$status"
done
out=$(cd "$E2E_ROOT" && "$BIN" ps -e "$ENVN" --config "$RUN/admin.json" 2>&1); code=$?
expect_code 'ambiguous environment refused' 1 "$code" "$out"
expect_contains 'ambiguity names projects' "$out" 'exists in several projects'
out=$(cd "$E2E_ROOT" && "$BIN" ps -e "$ENVN" --project "$P2" --config "$RUN/admin.json" 2>&1); expect_code 'explicit project resolves ambiguity' 0 "$?" "$out"
tui_dir=$LOG/tui-p2
rm -rf "$tui_dir"; mkdir -p "$tui_dir"
cat > "$tui_dir/script.json" <<JSON
[
  {"wait_text": "$P2/$ENVN", "timeout": "20s"},
  {"wait_text": "web", "timeout": "20s"},
  {"snapshot": "first"},
  {"keys": ["q"]}
]
JSON
out=$("$TUI_BIN" --command "$BIN ui -e $ENVN --project $P2 --config $RUN/admin.json" --size 200x40 --script "$tui_dir/script.json" --out "$tui_dir/out" --timeout 60s --redact-env "$(env_var "$P2" "$ENVN")" 2>&1); code=$?
expect_code "the terminal interface opens P2/E" 0 "$code" "$out"
screen=$(cat "$tui_dir"/out/*first*.txt 2>/dev/null)
expect_contains "the first screen names P2/E" "$screen" "$P2/$ENVN"
want=$(printf '%s\n' web "$P2-$ENVN-db" | sort)
tui_names=$(printf '%s\n' "$screen" | python3 -c '
import re, sys
rows = []
for line in sys.stdin:
    m = re.search(r"│ [▌ ]  (\S+)\s+(image|compose|swarm)\s+\S+\s+(\S+)", line)
    if m and m.group(1) in ("web", "db"):
        rows.append(m.group(1) + " " + m.group(3))
print("\n".join(sorted(rows)))
')
tui_want=$(printf '%s\n' "web $P2-$ENVN-web-main" "db $P2-$ENVN-db" | sort)
expect_eq "the first screen lists P2/E app keys and Docker names" "$tui_want" "$tui_names"
expect_not_contains "the first screen excludes the first project's compose app" "$screen" "$PROJECT-$ENVN-db"
expect_not_contains "the first screen excludes the other environment's compose app" "$screen" "$PROJECT-${EB}-db"
mcp_dir=$LOG/mcp-p2
rm -rf "$mcp_dir"; mkdir -p "$mcp_dir"
cat > "$mcp_dir/calls.json" <<'JSON'
[{"tool":"list_resources"}]
JSON
out=$("$MCP_BIN" --command "$BIN mcp -e $ENVN --project $P2 --config $RUN/admin.json --manifest-dir $(env_dir "$P2" "$ENVN")" --script "$mcp_dir/calls.json" --out "$mcp_dir/results.json" --timeout 60s 2>&1); code=$?
expect_code "mcp list_resources of P2/E" 0 "$code" "$out"
mcp_err=$(jq -r '.calls[0].is_error' "$mcp_dir/results.json")
expect_eq "list_resources is not an error" false "$mcp_err"
mcp_text=$(jq -r '.calls[0].structured.resources[].ref.name' "$mcp_dir/results.json")
mcp_names=$(jq -r --arg p "$PROJECT-" '.calls[0].structured.resources[].ref.name | select(. == "web" or startswith($p))' "$mcp_dir/results.json" | sort)
expect_eq "list_resources names exactly P2/E web and db among this fixture" "$want" "$mcp_names"
expect_not_contains "list_resources excludes the first project's compose app" "$mcp_text" "$PROJECT-$ENVN-db"
expect_not_contains "list_resources excludes the other environment's compose app" "$mcp_text" "$PROJECT-${EB}-db"
out=$(env_cmd "$PROJECT" "$ENVN" deploy web --version v1 --manifest-dir "$(env_dir "$P2" "$ENVN")" 2>&1); code=$?
expect_code 'other manifest refused' 2 "$code" "$out"
expect_contains 'mismatch names project' "$out" 'is for project'
first_db=$(d ps -q --filter "label=com.docker.compose.project=$PROJECT-$ENVN-db")
# A second app in the same environment cannot reuse a Compose project either.
dir=$(env_dir "$PROJECT" "$ENVN")
cp "$dir/kedgr.yml" "$dir/original.yml"
python3 - "$dir/kedgr.yml" "$PROJECT-$ENVN-db" <<'PY'
import sys
p, name = sys.argv[1:]
s = open(p).read().replace('jobs:\n', '  duplicate:\n    kind: compose\n    file: compose.yml\n    project_name: '+name+'\njobs:\n')
open(p, 'w').write(s)
PY
out=$(env_cmd "$PROJECT" "$ENVN" deploy duplicate 2>&1); code=$?
expect_code 'duplicate Compose project in one environment refused' 1 "$code" "$out"
expect_contains 'duplicate refusal names both apps' "$out" "Compose project $PROJECT-$ENVN-db is shared by apps db and duplicate"
mv "$dir/original.yml" "$dir/kedgr.yml"
# A claimed Compose project and a claimed volume cannot be used by another environment.
dir=$(env_dir "$P2" "$ENVN")
cp "$dir/kedgr.yml" "$dir/original.yml"
sed -i "/file: compose.yml/a\\    project_name: $PROJECT-$ENVN-db" "$dir/kedgr.yml"
out=$(env_cmd "$P2" "$ENVN" deploy db 2>&1); code=$?
expect_code 'claimed Compose project refused' 1 "$code" "$out"
expect_contains 'Compose refusal names the project' "$out" "Compose project name is taken by another project or environment on this server"
mv "$dir/original.yml" "$dir/kedgr.yml"
sed -i "s/pgdata: {}/pgdata: {name: ${PROJECT}-${ENVN}-db_pgdata}/" "$dir/compose.yml"
out=$(env_cmd "$P2" "$ENVN" deploy db 2>&1); code=$?
expect_code 'claimed Compose volume refused' 1 "$code" "$out"
expect_contains 'volume refusal names the file key' "$out" "Compose volumes.pgdata name is taken by another project or environment on this server"
expect_eq 'first Compose container survives refused claims' "$first_db" "$(d ps -q --filter "label=com.docker.compose.project=$PROJECT-$ENVN-db")"
# A kept Compose volume remains claimed after removal.
out=$(env_cmd "$PROJECT" "$EB" remove db 2>&1); expect_code 'remove db but keep volume' 0 "$?" "$out"
sed -i "s/${PROJECT}-${ENVN}-db_pgdata/${PROJECT}-${EB}-db_pgdata/" "$dir/compose.yml"
out=$(env_cmd "$P2" "$ENVN" deploy db 2>&1); code=$?
expect_code 'kept volume refused' 1 "$code" "$out"
expect_contains 'kept volume refusal names the file key' "$out" "Compose volumes.pgdata name is taken by another project or environment on this server"
out=$(env_cmd "$PROJECT" "$EB" deploy db 2>&1); expect_code 'redeploy db after kept-volume check' 0 "$?" "$out"
# A graceful agent restart keeps workload containers and interrupts the job in its own environment.
ids=$(for pair in "$PROJECT $ENVN" "$P2 $ENVN" "$PROJECT $EB"; do read -r p e <<< "$pair"; d ps -q --filter "label=com.docker.swarm.service.name=$p-$e-web-main"; d ps -q --filter "label=com.docker.compose.project=$p-$e-db"; done)
env_cmd "$PROJECT" "$EB" job run hold > "$RUN/hold.out" 2>&1 & jobpid=$!
ready=1
for i in $(seq 1 120); do
  out=$(env_cmd "$PROJECT" "$EB" exec web -- test -e /data/ready 2>&1); ready=$?
  [ "$ready" -eq 0 ] && break
  sleep 0.5
done
expect_code 'job installed its TERM handler' 0 "$ready" "$out"
stop_agent
wait "$jobpid" || true
start_agent || exit 1
for id in $ids; do state=$(d inspect -f '{{.State.Running}}' "$id" 2>/dev/null); expect_eq "container $id survives restart" true "$state"; done
out=$(env_cmd "$PROJECT" "$EB" jobs 2>&1); expect_contains 'job interrupted on graceful stop' "$out" interrupted
expect_contains 'job reports shutdown' "$out" 'agent stopped during the run'
for pair in "$PROJECT $ENVN" "$P2 $ENVN"; do
  read -r p e <<< "$pair"
  out=$(env_cmd "$p" "$e" jobs 2>&1); expect_not_contains "other jobs unaffected $p/$e" "$out" interrupted
done
out=$(env_cmd "$PROJECT" "$EB" exec web -- rm -f /data/ready 2>&1); expect_code 'clear readiness marker' 0 "$?" "$out"
# Move both survivors twice before destroying the only environment that pulled v1.
for pair in "$P2 $ENVN" "$PROJECT $EB"; do
  read -r p e <<< "$pair"
  for version in v2 v3; do
    out=$(env_cmd "$p" "$e" deploy web --version "$version" 2>&1); code=$?
    expect_code "deploy $p/$e $version" 0 "$code" "$out"
  done
  for field in Spec PreviousSpec; do
    spec_image=$(d service inspect --format "{{.${field}.TaskTemplate.ContainerSpec.Image}}" "$p-$e-web-main" 2>&1); code=$?
    expect_code "read $field image $p/$e" 0 "$code" "$spec_image"
    spec_id=$(d image inspect --format '{{.Id}}' "$spec_image" 2>&1); code=$?
    expect_code "resolve $field image $p/$e" 0 "$code" "$spec_id"
    expect_not_contains "$field image $p/$e is not v1" "$spec_image" "$WEB_V1_DIGEST"
    if [ "$spec_id" != "$image_id" ]; then pass "$field image ID $p/$e is not v1"; else fail "$field image ID $p/$e is not v1" "$spec_image"; fi
  done
done
# A running job in the surviving environment must outlive another environment's destroy.
env_cmd "$PROJECT" "$EB" job run hold > "$RUN/hold-after.out" 2>&1 & jobpid=$!
ready=1
for i in $(seq 1 120); do
  out=$(env_cmd "$PROJECT" "$EB" exec web -- test -e /data/ready 2>&1); ready=$?
  [ "$ready" -eq 0 ] && break
  sleep 0.5
done
expect_code 'second hold job is ready' 0 "$ready" "$out"
# Stop the last v1 workload without removing its release before checking Docker references.
out=$(env_cmd "$PROJECT" "$ENVN" scale web --role main --replicas 0 2>&1); expect_code 'scale first web to zero' 0 "$?" "$out"
# Stopped task containers also hold Docker image references. Remove only this fixture's old v1 tasks.
for pair in "$PROJECT $ENVN" "$P2 $ENVN" "$PROJECT $EB"; do
  read -r p e <<< "$pair"
  for id in $(d ps -aq --filter "label=com.docker.swarm.service.name=$p-$e-web-main" --filter status=exited); do
    image=$(d inspect -f '{{.Config.Image}}' "$id")
    case "$image" in *"$WEB_V1_DIGEST"*) d rm "$id" >/dev/null || fail 'remove stopped v1 task' "$id" ;; esac
  done
done
v1_id=$(d image inspect --format '{{.Id}}' "$REG/e2e/web@$WEB_V1_DIGEST" 2>&1); code=$?
expect_code 'inspect v1 image ID before destroy' 0 "$code" "$v1_id"
[ -n "$v1_id" ] || fail 'v1 image ID is present' 'empty ID'
inventory=$(container_image_inventory 2>&1); code=$?
expect_code 'list all container image IDs before destroy' 0 "$code" "$inventory"
if [ "$code" -eq 0 ]; then
  holders=$(jq -r --arg image "$v1_id" '.[] | select(.ImageID == $image) | .Id' <<< "$inventory")
  expect_eq 'no container holds v1' '' "$holders"
fi
out=$(env_cmd "$PROJECT" "$ENVN" destroy --confirm "$PROJECT/$ENVN" 2>&1); expect_code 'destroy first environment' 0 "$?" "$out"
d image inspect "$REG/e2e/web@$WEB_V1_DIGEST" >/dev/null 2>&1; expect_code 'retained v1 image remains' 0 "$?"
history=$(env_cmd "$PROJECT" "$EB" history web --json 2>&1)
release=$(printf '%s' "$history" | python3 -c 'import json,sys; x=json.load(sys.stdin); print(next(r["id"] for r in x if "'"$WEB_V1_DIGEST"'" in str(r)))')
out=$(env_cmd "$PROJECT" "$EB" rollback web --to "$release" 2>&1); expect_code 'rollback to retained v1' 0 "$?" "$out"
for pair in "$P2 $ENVN" "$PROJECT $EB"; do
  read -r p e <<< "$pair"
  out=$(env_cmd "$p" "$e" ps 2>&1); expect_code "ps survives destroy $p/$e" 0 "$?" "$out"
  out=$(env_cmd "$p" "$e" history web 2>&1); expect_code "history survives destroy $p/$e" 0 "$?" "$out"
  d network inspect "$p-$e" >/dev/null 2>&1; expect_code "network survives destroy $p/$e" 0 "$?"
  d volume inspect "${p}-${e}_data" >/dev/null 2>&1; expect_code "volume survives destroy $p/$e" 0 "$?"
done
out=$(env_cmd "$PROJECT" "$EB" run web -- touch /data/go 2>&1); expect_code 'finish surviving job' 0 "$?" "$out"
wait "$jobpid"; expect_code 'surviving job succeeds' 0 "$?" "$(cat "$RUN/hold-after.out")"
expect_contains 'job reports success' "$(cat "$RUN/hold-after.out")" 'status: succeeded'
finish
