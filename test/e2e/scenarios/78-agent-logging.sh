#!/bin/bash
# The agent defaults to text and logs Docker timings at debug. Both formats carry operation identity and safe OTLP notices.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"

response_marker=private-otlp-collector-response
coproc METRICS_RECEIVER {
  RESPONSE_MARKER="$response_marker" exec python3 - 2>/dev/null <<'PY'
import http.server
import os


class Receiver(http.server.BaseHTTPRequestHandler):
    metrics_exports = 0

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/reset":
            self.send_error(404)
            return
        Receiver.metrics_exports = 0
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == "/v1/logs":
            self.send_response(200)
            self.end_headers()
            return
        if self.path != "/v1/metrics":
            self.send_error(404)
            return
        Receiver.metrics_exports += 1
        status = 500 if Receiver.metrics_exports <= 2 else 200
        self.send_response(status)
        self.send_header("Content-Type", "application/x-protobuf")
        self.end_headers()
        if status == 500:
            self.wfile.write(os.environ["RESPONSE_MARKER"].encode())
        if Receiver.metrics_exports <= 3:
            print(status, flush=True)


with http.server.HTTPServer(("127.0.0.1", 0), Receiver) as server:
    print(server.server_port, flush=True)
    server.serve_forever()
PY
}
receiver_pid=$METRICS_RECEIVER_PID
receiver_output=${METRICS_RECEIVER[0]}
trap 'kill "$receiver_pid" 2>/dev/null; wait "$receiver_pid" 2>/dev/null || true' EXIT
if ! IFS= read -r -t 15 receiver_port <&"$receiver_output"; then
  fail "start the metrics receiver" "no listener announced"
  finish
fi

secret_marker=fixture-agent-log-secret-value
request_marker=fixture-agent-log-request-body
unknown_key=fixture_agent_log_unknown_key
rejected_marker=fixture-agent-log-rejected-value
if ! printf '%s' "$secret_marker" | adm secret set LOGGING_FIXTURE_SECRET >/dev/null 2>&1; then
  fail "store the fixture secret" "secret set failed"
  finish
fi

cat <<YML | write_manifest
project: $PROJECT
network: $NETWORK
telemetry:
  otlp_endpoint: http://127.0.0.1:$receiver_port
apps:
  web:
    kind: image
    image: $REG/e2e/web
    env:
      plain:
        LOGGING_FIXTURE_NOTE: $request_marker
      secret:
        - LOGGING_FIXTURE_SECRET
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 2
YML

deploy_with_logging() {
  local format=$1 version=$2 out code
  out=$(adm deploy web --version "$version" --manifest-dir "$MAN" 2>&1); code=$?
  expect_code "$format: deploy web with OTLP metrics" 0 "$code" "$out"
  [ "$code" -eq 0 ] || finish
  operation_id=$(printf '%s\n' "$out" | grep -oE '\b[0-9a-f]{32}\b' | sed -n '1p')
  if [ -z "$operation_id" ]; then
    fail "$format: deploy returns an operation ID" "no operation ID in the CLI result"
    finish
  fi
}

reject_logged_request() {
  local format=$1 status
  if ! status=$(printf 'Authorization: Bearer %s\n' "$KEDGR_ADMIN_TOKEN" |
    curl_local --header @- --header 'Content-Type: application/json' \
      --data-binary @<(printf '{"%s":"%s"}' "$unknown_key" "$rejected_marker") \
      --output "$RUN/logging-refusal.json" --write-out '%{http_code}' \
      "http://$AGENT_LISTEN/v1/projects/$PROJECT/environments/$ENVN/deploys"); then
    fail "$format: the malformed request is refused" "request failed"
  elif [ "$status" != 400 ] || ! jq -e '. == {"code":"bad_request","message":"invalid request"}' "$RUN/logging-refusal.json" >/dev/null 2>&1; then
    fail "$format: the malformed request is refused" "unexpected HTTP status or refusal"
  else
    pass "$format: the malformed request is refused"
  fi
}

check_request_privacy() {
  local format=$1 result=0
  printf '%s\n' "$KEDGR_ADMIN_TOKEN" "$secret_marker" "$request_marker" "$unknown_key" "$rejected_marker" "$response_marker" |
    grep -F -f - -- "$agent_log" >/dev/null || result=$?
  case "$result" in
    0) fail "$format: agent output omits request secrets and bodies" "" ;;
    1) pass "$format: agent output omits request secrets and bodies" ;;
    *) fail "$format: agent output omits request secrets and bodies" "could not scan the capture" ;;
  esac
}

deploy_with_logging text v1
reject_logged_request text

agent_log="$LOG/agent.log"
recovery_notice="telemetry: export succeeded again"
failure_notice="metrics export failed (HTTP 500)"
observe_recovery() {
  local format=$1 want status
  # The manifest can take a minute to become active in the exporter, which then sends every ten seconds.
  for want in 500 500 200; do
    if ! IFS= read -r -t 120 status <&"$receiver_output" || [ "$status" != "$want" ]; then
      fail "$format: observe two failed exports and recovery" "receiver did not report the expected sequence"
      finish
    fi
  done
  pass "$format: the receiver observed two failed exports and recovery"
  if ! wait_for "metrics recovery notice" grep -Fq -- "$recovery_notice" "$agent_log"; then
    fail "$format: log metrics recovery" "no recovery notice"
    finish
  fi
  if grep -Fq -- "$response_marker" "$agent_log"; then
    fail "$format: the agent log omits collector response text" "private response text found"
  else
    pass "$format: the agent log omits collector response text"
  fi
}

observe_recovery text
text_lifecycle() {
  python3 - "$agent_log" "$operation_id" "$PROJECT" "$ENVN" <<'PY'
import shlex
import sys

path, operation_id, project, environment = sys.argv[1:]
records = {"operation started": [], "operation ended": []}
with open(path) as capture:
    for line in capture:
        if not any(message in line for message in records):
            continue
        fields = dict(token.split("=", 1) for token in shlex.split(line) if "=" in token)
        message = fields.get("msg")
        if message in records and fields.get("operation_id") == operation_id:
            records[message].append(fields)

expected = {"level": "INFO", "project": project, "environment": environment,
            "operation_id": operation_id, "operation_kind": "deploy", "actor": "admin"}
for message, matches in records.items():
    fields = dict(expected, state="succeeded") if message == "operation ended" else expected
    if len(matches) != 1 or any(matches[0].get(key) != value for key, value in fields.items()):
        sys.exit(1)
PY
}
if wait_for "text operation lifecycle" text_lifecycle; then
  pass "text: the returned operation ID has one scoped start and succeeded end"
else
  fail "text: the returned operation ID has one scoped start and succeeded end" "missing or unexpected operation records"
fi
if grep -Eq '^time=[^ ]+ level=INFO msg="kedgr agent .+ listening on ' "$agent_log"; then
  pass "default settings write a text listening notice"
else
  fail "default settings write a text listening notice" "no text listening record"
fi
if grep -Fq -- "telemetry: export failed: $failure_notice" "$agent_log"; then
  pass "text: the failure notice includes HTTP status 500"
else
  fail "text: the failure notice includes HTTP status 500" "no safe failure notice"
fi
expect_eq "text: both failures produce one notice" 1 "$(grep -Fc -- "$failure_notice" "$agent_log")"
expect_eq "text: recovery produces one notice" 1 "$(grep -Fc -- "$recovery_notice" "$agent_log")"

stop_agent
check_request_privacy text
if grep -Fq 'msg="docker call"' "$agent_log"; then
  fail "default settings omit Docker timing records" "found a Docker timing record"
else
  pass "default settings omit Docker timing records"
fi
if ! mv -- "$agent_log" "$LOG/agent-text.log" ||
   ! jq '.log_format = "json" | .log_level = "debug"' "$RUN/agent.json" > "$RUN/agent.json.new" ||
   ! chmod 600 "$RUN/agent.json.new" ||
   ! mv -f -- "$RUN/agent.json.new" "$RUN/agent.json" ||
   ! curl_local -fsS -o /dev/null "http://127.0.0.1:$receiver_port/reset" ||
   ! start_agent; then
  fail "restart the agent with JSON debug logging" "could not prepare or start the agent"
  finish
fi

deploy_with_logging json v2
reject_logged_request json
observe_recovery json
stop_agent
check_request_privacy json
json_capture() {
  jq -Rse --arg listen "$AGENT_LISTEN" --arg failure "telemetry: export failed: $failure_notice" --arg recovery "$recovery_notice" \
    --arg id "$operation_id" --arg project "$PROJECT" --arg environment "$ENVN" '
    split("\n") | map(select(length > 0) | fromjson)
    | all(.[]; type == "object" and (.msg | type == "string"))
      and any(.[]; .msg | startswith("kedgr agent ") and endswith(" listening on " + $listen))
      and ([.[] | select(.msg | startswith("telemetry: export failed: ")) | .msg] == [$failure])
      and ([.[] | select(.msg == $recovery)] | length == 1)
      and ([.[] | select(.operation_id == $id and (.msg == "operation started" or .msg == "operation ended"))]
        | all(.[]; .level == "INFO" and .project == $project and .environment == $environment
          and .operation_kind == "deploy" and .actor == "admin")
          and (map([.msg, .state]) == [["operation started", null], ["operation ended", "succeeded"]]))
      and any(.[]; .msg == "docker call" and .level == "DEBUG" and .operation_id == $id
        and .project == $project and .environment == $environment and .operation_kind == "deploy" and .actor == "admin"
        and .method == "GET" and .endpoint == "/images/{ref}/json"
        and (.status | type == "number") and .status >= 200 and .status < 300
        and (.duration_ms | type == "number") and .duration_ms >= 0)
  ' "$agent_log" >/dev/null 2>&1
}
if json_capture; then
  pass "JSON: every line is a record and one failure and one recovery are present"
  pass "JSON: the returned operation ID has one scoped start and succeeded end"
  pass "JSON: the returned operation ID has a successful debug image inspection"
else
  fail "JSON: the capture has scoped lifecycle, Docker timing, and telemetry records" "invalid records or unexpected messages"
fi

finish
