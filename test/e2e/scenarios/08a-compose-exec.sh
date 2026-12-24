#!/bin/bash
# 08a-compose-exec proves exec on a Compose app. --service picks the running container of a service, a dry run names the
# project and service the command would run in and runs nothing, and a flag the app's kind does not take is refused. The
# database service runs postgres:17-alpine, which the fixture has, and the second service runs the e2e web image with a
# command that only waits, because the fixture has no internet access to pull other images.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

cat > "$MAN/compose.yml" <<YML
services:
  postgres:
    image: postgres:17-alpine
    environment:
      POSTGRES_PASSWORD: \${POSTGRES_PASSWORD}
    volumes: ["pgdata:/var/lib/postgresql/data"]
  side:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    entrypoint: ["sleep", "3600"]
volumes:
  pgdata: {}
YML

# Postgres must write only into a pgdata volume this run creates. The harness checks Compose resources by project label, so
# refuse a volume of that exact name, labelled or not, before the first deploy; listing must succeed to prove it is absent.
refuse_existing_volume "$PROJECT-$ENVN-db_pgdata" || exit 1

# The manifest has the image app web (from base_manifest) and the Compose app db. POSTGRES_PASSWORD reaches the project's
# .env through env.plain, and the Compose file reads it as ${POSTGRES_PASSWORD}.
{
  base_manifest
  cat <<YML
  db:
    kind: compose
    file: compose.yml
    env:
      plain:
        POSTGRES_PASSWORD: e2e-pass
YML
} | write_manifest

out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy the Compose app" 0 "$code" "$out"

ready=1
for _ in $(seq 1 60); do
  out=$(adm exec db --service postgres -- pg_isready -U postgres 2>&1); code=$?
  if [ "$code" -eq 0 ]; then
    ready=0
    break
  fi
  sleep 1
done
expect_code "postgres accepts connections" 0 "$ready" "$out"

out=$(adm exec db --service postgres -- psql -U postgres -tAc "select 40+2" 2>&1); code=$?
expect_code "exec runs psql in the postgres service" 0 "$code" "$out"
# The CLI prints the operation's events and record before the command's output, so the answer is one line of it.
answer=1
grep -qx 42 <<<"$out" && answer=0
expect_code "psql prints the answer on its own line" 0 "$answer" "$out"

out=$(adm exec db --service side -- true 2>&1); code=$?
expect_code "exec picks the other service by name" 0 "$code" "$out"

out=$(adm exec db -- true 2>&1); code=$?
expect_code "exec without --service is refused, the app has two services" 1 "$code" "$out"
expect_contains "the refusal names --service" "$out" "name one with --service"

out=$(adm exec db --dry-run -- true 2>&1); code=$?
expect_code "a dry run without --service is refused too" 1 "$code" "$out"
expect_contains "the dry-run refusal names --service" "$out" "name one with --service"

out=$(adm exec db --role x -- true 2>&1); code=$?
expect_code "exec with --role is refused for a Compose app" 1 "$code" "$out"
expect_contains "the refusal says Compose apps have no roles" "$out" "compose apps have no roles"

before=$(adm audit 2>&1)
out=$(adm exec db --service postgres --dry-run -- psql -c x 2>&1); code=$?
expect_code "exec dry run plans for a service" 0 "$code" "$out"
expect_contains "the plan names the project and service" "$out" "target: $PROJECT-$ENVN-db/postgres"
expect_contains "the plan names the command" "$out" "psql"
expect_eq "the dry run records nothing" "$before" "$(adm audit 2>&1)"

out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy the image app beside it" 0 "$code" "$out"

out=$(adm exec web --dry-run -- true 2>&1); code=$?
expect_code "exec dry run for an image app plans" 0 "$code" "$out"
expect_contains "the plan names the role's Swarm service" "$out" "target: $PROJECT-$ENVN-web-main"

out=$(adm exec web --service x -- true 2>&1); code=$?
expect_code "--service is refused for an image app" 1 "$code" "$out"
expect_contains "the refusal says to use --role" "$out" "use --role for an image app"

# A Compose job runs as an exec, which Docker cannot stop: a cancel ends the run, and the command goes on. Until Docker says
# it has ended, the job counts as running and another run is refused. The command blocks on a FIFO until it is fed, and
# leaves a marker on its way out so the run after it ends at once. The volume backup pgdata needs that job first.
cat >> "$MAN/kedgr.yml" <<YML
jobs:
  hang:
    app: db
    service: postgres
    timeout: 5m
    command: ["sh", "-c", "[ -e /tmp/hang.done ] && exit 0; mkfifo /tmp/hang.fifo && cat /tmp/hang.fifo && rm /tmp/hang.fifo && touch /tmp/hang.done"]
  loud:
    app: db
    service: postgres
    timeout: 5s
    command: ["sh", "-c", "trap '' PIPE; until [ -e /tmp/loud.stop ]; do echo out; echo err >&2; echo line >> /tmp/loud.log; sleep 1; done"]
destinations:
  offsite:
    type: s3
    endpoint: http://$S3_LISTEN
    bucket: $S3_BUCKET
    access_key_secret: S3_ACCESS_KEY
    secret_key_secret: S3_SECRET_KEY
backups:
  pgdata:
    app: db
    volume: pgdata
    before: hang
    destination: offsite
YML
printf 'AKIAE2ETESTACCESS' | adm secret set S3_ACCESS_KEY > /dev/null 2>&1
printf 'e2e-test-secret-key-0123456789' | adm secret set S3_SECRET_KEY > /dev/null 2>&1
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy the Compose app with a job" 0 "$code" "$out"
adm job run hang > "$LOG/08a-hang.out" 2>&1 &
pid=$!
# release_hang releases what the step holds on every early exit: it ends the run, feeds the FIFO if it exists (bounded by
# timeout), and ends and joins the background CLI, so the scenario never waits for the job's time limit.
release_hang() {
  adm job cancel hang > /dev/null 2>&1
  adm exec db --service postgres -- sh -c '[ ! -p /tmp/hang.fifo ] || timeout 30 sh -c "echo go > /tmp/hang.fifo"' > /dev/null 2>&1
  kill "$pid" 2> /dev/null
  wait "$pid"
}
if ! wait_for "the job's command" adm exec db --service postgres -- test -p /tmp/hang.fifo; then
  fail "the job's command starts" "$(cat "$LOG/08a-hang.out")"
  release_hang
  finish
fi
pass "the job's command starts"
out=$(adm job cancel hang 2>&1); code=$?
if [ "$code" -ne 0 ]; then
  fail "cancel the Compose job's run" "exit $code: $out"
  release_hang
  finish
fi
pass "cancel the Compose job's run"
wait "$pid"; code=$?
expect_code "the cancelled Compose job run fails" 1 "$code" "$(cat "$LOG/08a-hang.out")"
expect_contains "the run says who cancelled it" "$(cat "$LOG/08a-hang.out")" "cancelled by"
out=$(adm exec db --service postgres -- test -p /tmp/hang.fifo 2>&1); code=$?
expect_code "the cancelled job's command still runs" 0 "$code" "$out"
out=$(adm job run hang 2>&1); code=$?
expect_code "a run while the command still runs is refused" 1 "$code" "$out"
expect_contains "the refusal says the job is running" "$out" "job is already running"
# A backup does not wait for a command that nothing bounds: one whose `before` job the command holds fails at once. timeout
# turns a backup that waits into a failure instead of a hang.
out=$(timeout 120 "$BIN" backup -e "$ENVN" --config "$RUN/admin.json" run pgdata 2>&1); code=$?
expect_code "a backup whose before job the command holds fails" 1 "$code" "$out"
expect_contains "the backup says the previous run may still be running" "$out" "preparation failed: previous run may still be running"
# The write opens the FIFO, which waits for its reader; timeout bounds it if the command is gone.
out=$(adm exec db --service postgres -- timeout 30 sh -c 'echo go > /tmp/hang.fifo' 2>&1); code=$?
expect_code "feed the job's command so it ends" 0 "$code" "$out"
# job_admitted JOB runs the job once and keeps its answer. It fails, and wait_for retries, only on the CLI's exact refusal of a
# job whose command still runs; any other answer ends the wait, and the first run admitted must succeed.
job_admitted() {
  local code
  adm job run "$1" > "$LOG/08a-rerun.out" 2>&1; code=$?
  echo "$code" > "$LOG/08a-rerun.code"
  ! { [ "$code" -eq 1 ] && grep -qxF "agent returned HTTP 409: job is already running" "$LOG/08a-rerun.out"; }
}
if wait_for "a run after the command ended" job_admitted hang; then
  expect_code "the first run admitted after the command ended succeeds" 0 "$(cat "$LOG/08a-rerun.code")" "$(cat "$LOG/08a-rerun.out")"
else
  fail "the job is admitted again once its command has ended" "$(cat "$LOG/08a-rerun.out")"
fi

# Docker calls an exec ended when a write to its closed output connection fails. The job loud writes to both streams every
# second, past its time limit and without dying of SIGPIPE, so its job stays held only if the agent keeps that connection.
out=$(adm job run loud 2>&1); code=$?
expect_code "a Compose job that never ends fails at its time limit" 1 "$code" "$out"
expect_contains "the run says it timed out" "$out" "timed out after 5s"
out=$(adm exec db --service postgres -- cp /tmp/loud.log /tmp/loud.mark 2>&1); code=$?
expect_code "mark how much the command wrote during its run" 0 "$code" "$out"
if wait_for "the command's later output" adm exec db --service postgres -- sh -c '[ "$(wc -l < /tmp/loud.log)" -ge "$(($(wc -l < /tmp/loud.mark) + 3))" ]'; then
  pass "the command goes on writing after its run ended"
else
  fail "the command goes on writing after its run ended" "$(adm exec db --service postgres -- wc -l /tmp/loud.log /tmp/loud.mark 2>&1)"
fi
out=$(adm job run loud 2>&1); code=$?
expect_code "a run while the writing command still runs is refused" 1 "$code" "$out"
expect_contains "the refusal says the writing job is running" "$out" "job is already running"
out=$(adm exec db --service postgres -- touch /tmp/loud.stop 2>&1); code=$?
expect_code "tell the writing command to end" 0 "$code" "$out"
if wait_for "a run after the writing command ended" job_admitted loud; then
  expect_code "the first run admitted after the writing command ended succeeds" 0 "$(cat "$LOG/08a-rerun.code")" "$(cat "$LOG/08a-rerun.out")"
else
  fail "the job is admitted again once its writing command has ended" "$(cat "$LOG/08a-rerun.out")"
fi

finish
