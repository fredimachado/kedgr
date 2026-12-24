#!/bin/bash
# 35-compose-one-shot proves that a Compose deploy judges readiness itself. A project with a long-running service web and a
# standalone one-shot job that exits with code 0 deploys: the job is a finished one-shot and does not fail the deploy, as it
# would under compose up --wait. A one-shot that exits with code 3 fails the deploy and the message names the service and
# the code. A service whose health check always fails fails it too, as unhealthy or, if Docker has not judged it in time, as
# not ready. A migrate one-shot that web depends on with service_completed_successfully deploys, because Compose waits for it.
# A deploy that changes web's image records its steps and each service's started and ready in the operation's event stream.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

proj="$PROJECT-$ENVN-db"

# The manifest has the Compose app db, with a short deploy_timeout so a service that never becomes ready fails quickly.
write_manifest <<YML
project: $PROJECT
network: $NETWORK
apps:
  db:
    kind: compose
    file: compose.yml
    deploy:
      deploy_timeout: 15s
YML

# write_compose JOB_ENTRYPOINT WEB_TEST [WEB_DIGEST]: a long-running web with a health check and a standalone job.
# sleep as PID 1 ignores SIGTERM. With init, replacing web does not spend 10s of the 15s deploy_timeout on stopping it.
write_compose() {
  cat > "$MAN/compose.yml" <<YML
services:
  web:
    image: $REG/e2e/web@${3:-$WEB_V1_DIGEST}
    entrypoint: ["sleep", "3600"]
    init: true
    healthcheck:
      test: $2
      interval: 1s
      timeout: 2s
      retries: 1
  job:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    entrypoint: $1
YML
}

# container_state SERVICE: the state and exit code of the container of the service in the project, such as "exited 0".
container_state() {
  local id
  id=$(d ps -aq --filter label=com.docker.compose.project="$proj" --filter label=com.docker.compose.service="$1" | sed -n '1p')
  d inspect --format '{{.State.Status}} {{.State.ExitCode}}' "$id" 2>/dev/null
}

# a. A one-shot that exits with code 0 beside a healthy service.
write_compose '["true"]' '["CMD", "true"]'
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy a project with a finished one-shot" 0 "$code" "$out"
expect_eq "the one-shot finished with code 0" "exited 0" "$(container_state job)"
expect_eq "the long-running service runs" "running 0" "$(container_state web)"

# The same project with a new image for web: the operation's event stream says what the deploy does.
write_compose '["true"]' '["CMD", "true"]' "$WEB_V2_DIGEST"
request="compose-progress-$(openssl rand -hex 16)"
out=$(adm deploy db --manifest-dir "$MAN" --request-id "$request" 2>&1); code=$?
expect_code "deploy a changed image" 0 "$code" "$out"
expect_contains "the output says that images are pulled" "$out" "  pulling images and starting services"
expect_contains "the output says that the deploy waits" "$out" "  waiting for services to be ready"
expect_contains "web runs the new image" "$(d inspect --format '{{.Config.Image}}' "$(d ps -q --filter label=com.docker.compose.project="$proj" --filter label=com.docker.compose.service=web)")" "$WEB_V2_DIGEST"
id=$(python3 - "$RUN/state/state.db" "$ENVN" "$request" <<'PY'
import sqlite3, sys
with sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True) as db:
    row = db.execute('SELECT id FROM operations WHERE environment=? AND request_id=?', sys.argv[2:]).fetchone()
    print(row[0] if row else '')
PY
); code=$?
events="$LOG/compose-progress-events.sse"
if [ "$code" != 0 ] || [ -z "$id" ]; then
  fail "find the operation of the changed image" "lookup exit $code, id '$id'"
elif ! curl --noproxy '*' --fail --silent --show-error --max-time 30 -H "Authorization: Bearer $KEDGR_ADMIN_TOKEN" \
  "http://$AGENT_LISTEN/v1/projects/$PROJECT/environments/$ENVN/operations/$id/events?progress=1" > "$events"; then
  fail "download the operation's event stream" "curl failed for operation $id"
elif python3 - "$events" <<'PY'
import json, sys
stream = []
for record in open(sys.argv[1]).read().split('\n\n'):
    fields = dict(line.split(': ', 1) for line in record.splitlines() if ': ' in line)
    kind = fields.get('event')
    data = json.loads(fields.get('data', '{}'))
    if kind == 'step':
        stream.append(data['step'])
    elif kind == 'rollout':
        stream.append(data['role'] + ' ' + data['status'])
    elif kind:
        stream.append(kind)
print(stream)
# Which service is ready first depends on the health check, so the two ready events have no order.
sys.exit(0 if stream[:5] == ['accepted', 'pulling images and starting services', 'waiting for services to be ready', 'job started', 'web started']
         and sorted(stream[5:7]) == ['job ready', 'web ready'] and stream[7:] == ['succeeded', 'terminal'] else 1)
PY
then pass "the event stream has the steps and each service's started and ready"
else fail "the event stream has the steps and each service's started and ready" "$(cat "$events")"; fi

# b. The one-shot now fails with code 3.
write_compose '["sh", "-c", "exit 3"]' '["CMD", "true"]'
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "a one-shot that exits with code 3 fails the deploy" 1 "$code" "$out"
expect_contains "the failure names the service and its exit code" "$out" "service job exited with code 3"

# c. A service whose health check always fails.
write_compose '["true"]' '["CMD", "false"]'
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "a service that never becomes healthy fails the deploy" 1 "$code" "$out"
if [[ $out == *"service web is unhealthy"* || $out == *"service web not ready after 15s"* ]]; then
  pass "the failure names the service and says unhealthy or not ready"
else
  fail "the failure names the service and says unhealthy or not ready" "$out"
fi

# d. A migrate one-shot that web depends on: Compose waits for it during up, and it is a finished one-shot afterwards.
# The 15s deploy_timeout is for step c to fail fast. This deploy must wait for migrate (sleep 2s) and web's healthcheck.
write_manifest <<YML
project: $PROJECT
network: $NETWORK
apps:
  db:
    kind: compose
    file: compose.yml
    deploy:
      deploy_timeout: 120s
YML
cat > "$MAN/compose.yml" <<YML
services:
  migrate:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    entrypoint: ["sh", "-c", "sleep 2"]
  web:
    image: $REG/e2e/web@$WEB_V1_DIGEST
    entrypoint: ["sleep", "3600"]
    healthcheck:
      test: ["CMD", "true"]
      interval: 1s
      timeout: 2s
      retries: 1
    depends_on:
      migrate:
        condition: service_completed_successfully
YML
out=$(adm deploy db --manifest-dir "$MAN" 2>&1); code=$?
expect_code "deploy a service that depends on a one-shot completing" 0 "$code" "$out"
expect_eq "the migrate one-shot finished with code 0" "exited 0" "$(container_state migrate)"
expect_eq "web runs after it" "running 0" "$(container_state web)"

finish
