#!/bin/bash
# A change whose answer is lost is sent again with the same request id, and kedgr follow finds the operation it admitted.
# kedgr follow also joins, by operation id, a deploy whose watch Ctrl-C ended.
# A loopback proxy forwards every request to the agent and, while its drop counter is above 0, reads the agent's answer to a
# non-dry admission and closes the connection without relaying it: the agent admitted the change, and the CLI never hears so.
set -uo pipefail
umask 077
. "$(dirname "$0")/../lib.sh"
DEST=${ENVN}c
RUN_ID="r92-$(openssl rand -hex 16)"
SERVICE="$PROJECT-$DEST-web-main"
PREFIX="/v1/projects/$PROJECT/environments"
GUIDANCE='the agent may have admitted this change: run kedgr follow with this request id in the same environment to follow it instead of starting another'
proxy_pids=()

# Stop the agent before inspecting its private durable admissions, then delete only a service
# whose current scope and generation match an operation admitted under this run's request IDs.
# An inspect failure proves absence only if a complete, warning-free inventory excludes the name.
# service_absent and cleanup_owned_services are scenario 47's.
service_absent() {
  local listing errors status
  listing=$(mktemp "$RUN/service-inventory.XXXXXX") || return 1
  errors=$(mktemp "$RUN/service-errors.XXXXXX") || { rm -f "$listing"; return 1; }
  if ! d service ls --format '{{json .}}' >"$listing" 2>"$errors" || [ -s "$errors" ]; then
    echo 'destination service inventory unavailable' >&2
    rm -f "$listing" "$errors"
    return 1
  fi
  python3 - "$listing" "$SERVICE" <<'PYLIST'
import json, sys
path, target = sys.argv[1:]
try:
    with open(path) as f: rows = [json.loads(line) for line in f if line.strip()]
    if any(not isinstance(r, dict) or not isinstance(r.get('ID'), str) or not r['ID'] or not isinstance(r.get('Name'), str) or not r['Name'] for r in rows): raise ValueError()
    if len({r['ID'] for r in rows}) != len(rows) or len({r['Name'] for r in rows}) != len(rows): raise ValueError()
    sys.exit(1 if any(r['Name'] == target for r in rows) else 0)
except (ValueError, OSError):
    sys.exit(2)
PYLIST
  status=$?
  rm -f "$listing" "$errors"
  if [ "$status" -ne 0 ]; then echo 'destination service lookup is uncertain' >&2; return 1; fi
}
cleanup_owned_services() {
  local id spec generation owned
  [ -f "$RUN/state2/state.db" ] || return 0
  owned=$(python3 - "$RUN/state2/state.db" "$DEST" "$RUN_ID" <<'PYSQL'
import sqlite3, sys
path, env, marker = sys.argv[1:]
con = sqlite3.connect('file:' + path + '?mode=ro', uri=True)
for (op,) in con.execute("SELECT o.id FROM operations o JOIN audit a ON a.environment=o.environment AND a.operation_id=o.id WHERE o.environment=? AND substr(o.request_id,1,?)=? AND a.outcome='accepted'", (env, len(marker)+1, marker+'-')):
    print(op)
PYSQL
  ) || return 1
  if ! spec=$(d service inspect --format '{{json .}}' "$SERVICE" 2>/dev/null); then
    service_absent
    return $?
  fi
  jq -e --arg name "$SERVICE" 'type == "object" and (.ID | type == "string" and length == 25) and (.Spec | type == "object") and .Spec.Name == $name and (.Spec.Labels | type == "object")' <<<"$spec" >/dev/null || { echo 'invalid destination service inspection' >&2; return 1; }
  id=$(jq -er '.ID' <<<"$spec") || return 1
  generation=$(jq -er --arg project "$PROJECT" --arg env "$DEST" --arg name "$SERVICE" '
    select(.Spec.Name == $name and .Spec.Labels["kedgr.project"] == $project and .Spec.Labels["kedgr.environment"] == $env and .Spec.Labels["kedgr.app"] == "web" and .Spec.Labels["kedgr.role"] == "main") |
    .Spec.Labels["kedgr.operation"] | select(type == "string" and length > 0)' <<<"$spec") || return 0
  if grep -Fxq -- "$generation" <<<"$owned"; then d service rm "$id" >/dev/null || return 1; fi
}
# Case F's pre_deploy command holds its deploy, and the environment's lock, until the scenario releases it. A case F that
# failed before that cancels the deploy and waits for its end, which also removes the hook container.
cancel_held_deploy() {
  local op
  [ -f "$RUN/state/state.db" ] || return 0
  op=$(query "$RUN/state/state.db" "SELECT id FROM operations WHERE environment=? AND state='running'" "$ENVN") || return 1
  [ -n "$op" ] || return 0
  adm cancel "$op" >/dev/null || return 1
  printf 'Authorization: Bearer %s\n' "$KEDGR_ADMIN_TOKEN" |
    curl_local --fail --max-time 60 --header @- "http://$AGENT_LISTEN$PREFIX/$ENVN/operations/$op/events" >/dev/null
}
cleanup() {
  local status=$? pid
  trap - EXIT
  cancel_held_deploy || status=1
  for pid in "${proxy_pids[@]}"; do kill "$pid" 2>/dev/null || :; done
  stop_agent2 || status=1
  cleanup_owned_services || status=1
  exit "$status"
}
# Installed before start_agent2, so a failure anywhere after it still removes what this run admitted.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat > "$RUN/92-proxy.py" <<'PYPROXY'
import http.client, http.server, json, socket, sys, threading
origin, state = sys.argv[1:]
host, port = origin.rsplit(':', 1)
lock = threading.Lock()
SKIP = {'connection', 'keep-alive', 'transfer-encoding', 'content-length', 'date', 'server'}

def take_drop():
    with lock:
        try:
            with open(state + '.drops') as f: n = int(f.read().strip() or '0')
        except FileNotFoundError:
            n = 0
        if n <= 0: return False
        with open(state + '.drops', 'w') as f: f.write(str(n - 1))
        return True

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def upstream(self, body):
        conn = http.client.HTTPConnection(host, int(port), timeout=300)
        headers = {k: v for k, v in self.headers.items() if k.lower() in ('authorization', 'content-type', 'accept', 'last-event-id')}
        conn.request(self.command, self.path, body=body, headers=headers)
        return conn, conn.getresponse()
    def relay_head(self, resp):
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in SKIP: self.send_header(k, v)
        self.end_headers()
    def do_GET(self):
        conn, resp = self.upstream(None)
        try:
            self.relay_head(resp)
            while True:
                chunk = resp.read1(65536)
                if not chunk: break
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            conn.close()
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        try: dry = json.loads(body).get('dry_run') is True
        except (ValueError, AttributeError): dry = False
        conn, resp = self.upstream(body)
        data = resp.read()
        conn.close()
        admission = self.path.split('?', 1)[0].endswith(('/deploys', '/restart'))
        drop = admission and not dry and take_drop()
        with lock, open(state + '.posts', 'a') as f:
            f.write(json.dumps({'path': self.path, 'body': body.decode(), 'dry_run': dry, 'status': resp.status, 'dropped': drop}) + '\n')
        if drop:
            self.connection.shutdown(socket.SHUT_RDWR)
            self.close_connection = True
            return
        self.relay_head(resp)
        self.wfile.write(data)

server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
server.daemon_threads = True
print(server.server_port, flush=True)
server.serve_forever()
PYPROXY

# start_proxy NAME ORIGIN: starts a proxy in front of ORIGIN whose drop counter is $RUN/92-NAME.drops and whose POST log is
# $RUN/92-NAME.posts, and sets proxy_port.
start_proxy() {
  local fd
  : > "$RUN/92-$1.posts" || return 1
  exec {fd}< <(exec python3 "$RUN/92-proxy.py" "$2" "$RUN/92-$1" 2>"$LOG/92-proxy-$1.log")
  proxy_pids+=("$!")
  IFS= read -r proxy_port <&"$fd" && [[ $proxy_port =~ ^[0-9]+$ ]]
}
# drops NAME N: clears the proxy's POST log and makes it lose the answers to the next N admissions.
drops() { : > "$RUN/92-$1.posts" && printf '%s\n' "$2" > "$RUN/92-$1.drops"; }
# proxy_config NAME ENV PORT [CONFIG]: CONFIG (default admin.json) with ENV's agent behind the proxy at PORT, written to
# $RUN/92-NAME.json.
proxy_config() {
  jq --arg project "$PROJECT" --arg env "$2" --arg url "http://127.0.0.1:$3" '.projects[$project].environments[$env].url = $url' "${4:-$RUN/admin.json}" > "$RUN/92-$1.json"
}
# admissions NAME PATH: the body of each non-dry POST to PATH that proxy NAME saw, one JSON string per line.
admissions() { jq -c --arg path "$2" 'select((.path | split("?")[0]) == $path and (.dry_run | not)) | .body' "$RUN/92-$1.posts"; }
# previews NAME PATH: how many dry runs to PATH the agent answered with 200 through proxy NAME.
previews() { jq -c --arg path "$2" 'select((.path | split("?")[0]) == $path and .dry_run and .status == 200)' "$RUN/92-$1.posts" | grep -c .; }
# check_admissions LABEL NAME PATH WANT: proxy NAME saw WANT byte-identical admissions to PATH. Sets id to their request id.
check_admissions() {
  local bodies
  bodies=$(admissions "$2" "$3")
  expect_eq "$1: admissions sent" "$4" "$(grep -c . <<<"$bodies")"
  expect_eq "$1: admissions are byte-identical" 1 "$(sort -u <<<"$bodies" | grep -c .)"
  id=$(head -n 1 <<<"$bodies" | jq -r 'fromjson | .request_id // empty')
  [ -n "$id" ] || { fail "$1: admission carries a request id" "$bodies"; finish; }
}
# query STATE_DB SQL [ARGS]: the first column of the first row, read-only.
query() {
  python3 - "$@" <<'PYSQL'
import sqlite3, sys
path, sql, *args = sys.argv[1:]
with sqlite3.connect('file:' + path + '?mode=ro', uri=True) as db:
    row = db.execute(sql, args).fetchone()
    print(row[0] if row else '')
PYSQL
}
ops() { query "$1" 'SELECT count(*) FROM operations WHERE environment=?' "$2"; }
# followed LABEL STATE_DB ENV STDOUT: the agent admitted one operation under $id, and STDOUT is its record, succeeded.
followed() {
  local op
  op=$(query "$2" 'SELECT id FROM operations WHERE environment=? AND request_id=?' "$3" "$id")
  expect_eq "$1: one operation for the request id" 1 "$(query "$2" 'SELECT count(*) FROM operations WHERE environment=? AND request_id=?' "$3" "$id")"
  if [ -n "$op" ] && jq -e --arg op "$op" '.id == $op and .state == "succeeded"' <<<"$4" >/dev/null; then
    pass "$1: followed the admitted operation to success"
  else
    fail "$1: followed the admitted operation to success" "operation '$op'"
    detail_block "$4"
  fi
}
restart_via() { "$BIN" restart -e "$ENVN" --config "$RUN/92-a.json" web "$@"; }

base_manifest | write_manifest
out=$(adm deploy web --version v1 --manifest-dir "$MAN" 2>&1); code=$?
expect_code 'deploy web v1' 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
start_proxy a "$AGENT_LISTEN" || { fail 'start proxy' 'no port'; finish; }
port=$proxy_port
proxy_config a "$ENVN" "$port" || { fail 'write proxy config' 'jq failed'; finish; }
STATE=$RUN/state/state.db
REASON="agent connection failed at 127.0.0.1:$port: connection failed"

# Case A: the second send gets the answer, and the CLI follows the operation the first send admitted.
drops a 1
out=$(restart_via --json 2>"$RUN/92-stderr"); code=$?
expect_code 'A: a resend recovers the lost answer' 0 "$code" "$out$(cat "$RUN/92-stderr")"
check_admissions A a "$PREFIX/$ENVN/restart" 2
followed A "$STATE" "$ENVN" "$out"

# Case B: every answer is lost. The CLI names the request id, and a rerun with it follows the same operation.
before=$(ops "$STATE" "$ENVN")
drops a 3
out=$(restart_via 2>&1); code=$?
expect_code 'B: every answer lost exits 1' 1 "$code" "$out"
check_admissions B a "$PREFIX/$ENVN/restart" 3
expect_contains 'B: connection diagnostic' "$out" "$REASON"
expect_contains 'B: request id' "$out" "request id: $id"
expect_contains 'B: follow guidance' "$out" "$GUIDANCE"
out=$(adm restart web --request-id "$id" --json 2>"$RUN/92-stderr"); code=$?
expect_code 'B: rerun with the request id' 0 "$code" "$out$(cat "$RUN/92-stderr")"
followed B "$STATE" "$ENVN" "$out"
expect_eq 'B: one operation in all' "$((before + 1))" "$(ops "$STATE" "$ENVN")"

# Case C: the same in JSON.
before=$(ops "$STATE" "$ENVN")
drops a 3
out=$(restart_via --json 2>"$RUN/92-stderr"); code=$?
expect_code 'C: every answer lost exits 1' 1 "$code" "$out$(cat "$RUN/92-stderr")"
check_admissions C a "$PREFIX/$ENVN/restart" 3
if jq -se --arg reason "$REASON" --arg id "$id" '. == [{code: "agent_connection_failed", reason: $reason, request_id: $id}]' <<<"$out" >/dev/null; then
  pass 'C: JSON names the request id'
else fail 'C: JSON names the request id' "$out"; fi
out=$(adm restart web --request-id "$id" --json 2>"$RUN/92-stderr"); code=$?
expect_code 'C: rerun with the request id' 0 "$code" "$out$(cat "$RUN/92-stderr")"
followed C "$STATE" "$ENVN" "$out"
expect_eq 'C: one operation in all' "$((before + 1))" "$(ops "$STATE" "$ENVN")"

# Case D: a deploy --diff cannot be rerun (its new preview expects another release), so it is followed.
drops a 3
record_deploy "$PROJECT" "$ENVN" web --version v2 --manifest-dir "$MAN" || { fail 'D: journal deploy names' 'record_deploy failed'; finish; }
out=$("$BIN" deploy -e "$ENVN" --config "$RUN/92-a.json" web --version v2 --diff --manifest-dir "$MAN" </dev/null 2>&1); code=$?
expect_code 'D: every answer lost exits 1' 1 "$code" "$out"
expect_eq 'D: one successful preview' 1 "$(previews a "$PREFIX/$ENVN/deploys")"
check_admissions D a "$PREFIX/$ENVN/deploys" 3
expect_contains 'D: request id' "$out" "request id: $id"
expect_contains 'D: follow guidance' "$out" "$GUIDANCE"
# follow goes through the recording proxy, with no drops, so a POST it sent would show in the log.
drops a 0
out=$("$BIN" follow -e "$ENVN" --config "$RUN/92-a.json" "$id" --json 2>"$RUN/92-stderr"); code=$?
expect_code 'D: follow the request id' 0 "$code" "$out$(cat "$RUN/92-stderr")"
followed D "$STATE" "$ENVN" "$out"
expect_eq 'D: follow sends no POST' 0 "$(grep -c . "$RUN/92-a.posts")"

# A send that cannot connect reached nothing, so it is sent once and names no request id. A loopback socket bound without
# listening refuses the connection and holds the port, so no other listener can take it before the restart has run.
before=$(ops "$STATE" "$ENVN")
coproc HOLD { exec python3 -c 'import socket, sys
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1], flush=True)
sys.stdin.read()'; }
proxy_pids+=("$HOLD_PID")
IFS= read -r closed <&"${HOLD[0]}" && [[ $closed =~ ^[0-9]+$ ]] || { fail 'dial: hold a refusing port' 'no port'; finish; }
proxy_config closed "$ENVN" "$closed" || { fail 'dial: write config' 'jq failed'; finish; }
out=$("$BIN" restart -e "$ENVN" --config "$RUN/92-closed.json" web 2>&1); code=$?
kill "$HOLD_PID" 2>/dev/null || :
expect_code 'dial: refused connection exits 1' 1 "$code" "$out"
expect_contains 'dial: connection refused' "$out" "agent connection failed at 127.0.0.1:$closed: connection refused"
expect_not_contains 'dial: no request id' "$out" 'request id:'
expect_eq 'dial: nothing admitted' "$before" "$(ops "$STATE" "$ENVN")"

# MCP: execute_resource_command resends a restart whose answer is lost and follows the operation. The ci token is an agent
# token with the deploy scope, so kedgr mcp offers writes, and the environment is unprotected, so the restart runs.
proxy_config ci "$ENVN" "$port" "$RUN/ci.json" || { fail 'mcp: write config' 'jq failed'; finish; }
drops a 1
printf '%s\n' '[{"tool":"execute_resource_command","args":{"command":"restart","resource_name":"web"}}]' > "$RUN/92-mcp-calls.json" ||
  { fail 'mcp: write calls' 'cannot write the script'; finish; }
"$MCP_BIN" --command "\"$BIN\" mcp -e $ENVN --project $PROJECT --config \"$RUN/92-ci.json\" --manifest-dir \"$MAN\"" \
  --script "$RUN/92-mcp-calls.json" --out "$RUN/92-mcp.json" --timeout 120s > "$RUN/92-mcp.out" 2> "$RUN/92-mcp.err"; code=$?
expect_code 'mcp: driver exits successfully' 0 "$code" "$(cat "$RUN/92-mcp.err")"
check_admissions mcp a "$PREFIX/$ENVN/restart" 2
op=$(query "$STATE" 'SELECT id FROM operations WHERE environment=? AND request_id=?' "$ENVN" "$id")
expect_eq 'mcp: one operation for the request id' 1 "$(query "$STATE" 'SELECT count(*) FROM operations WHERE environment=? AND request_id=?' "$ENVN" "$id")"
if [ -n "$op" ] && jq -e --arg op "$op" '.calls[0] | .is_error == false and .structured.state == "succeeded" and .structured.operation_id == $op' "$RUN/92-mcp.json" >/dev/null; then
  pass 'mcp: a resend recovers the lost answer and follows the operation to success'
else
  fail 'mcp: a resend recovers the lost answer and follows the operation to success' "operation '$op'"
  detail_block "$(cat "$RUN/92-mcp.json")"
fi

# Case E: a promotion is confirmed at its prompt, then every answer to its admission is lost. It is followed, not rerun.
start_agent2 || { fail 'start second agent' 'fixture failed'; finish; }
start_proxy e "$AGENT2_LISTEN" || { fail 'start destination proxy' 'no port'; finish; }
proxy_config e "$DEST" "$proxy_port" || { fail 'write destination proxy config' 'jq failed'; finish; }
given="$RUN_ID-$(openssl rand -hex 8)"
drops e 3
python3 - "$BIN" "$ENVN" "$DEST" "$PROJECT" "$RUN/92-e.json" "$MAN" "$LOG/92-promote.log" "$given" <<'PY'
import errno, os, pty, select, subprocess, sys, time
binary, source, dest, project, config, manifest, log, request_id = sys.argv[1:]
master, slave = pty.openpty()
cmd = [binary, 'promote', 'web', '-e', dest, '--project', project, '--config', config, '--manifest-dir', manifest, '--from', source, '--request-id', request_id]
proc = subprocess.Popen(cmd, cwd=manifest, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
data = bytearray()
prompted = False
code = 100
try:
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 1)
        if ready:
            try: chunk = os.read(master, 65536)
            except OSError as e:
                if e.errno == errno.EIO: break
                raise
            if not chunk: break
            data.extend(chunk)
            if not prompted and b'Proceed with this deploy? [y/N] ' in data:
                prompted = True
                os.write(master, b'y\n')
        if proc.poll() is not None and not ready: break
    else: raise RuntimeError('promotion timed out')
    code = proc.wait(timeout=10)
    if not prompted: code = 101
finally:
    if proc.poll() is None: proc.kill(); proc.wait()
    os.close(master)
    # Only fixture token variables exist in this child; never archive their values.
    for key, value in os.environ.items():
        if key.startswith('KEDGR_') and 'TOKEN' in key and value:
            data = data.replace(value.encode(), b'[redacted]')
    with open(log, 'wb') as f: f.write(data)
sys.exit(code)
PY
code=$?
log=$(tr -d '\r' < "$LOG/92-promote.log")
expect_code 'E: confirmed promotion whose answers are lost exits 1' 1 "$code" "$log"
expect_eq 'E: one successful preview' 1 "$(previews e "$PREFIX/$DEST/deploys")"
check_admissions E e "$PREFIX/$DEST/deploys" 3
expect_eq 'E: the admissions carry the given request id' "$given" "$id"
expect_contains 'E: request id' "$log" "request id: $id"
expect_contains 'E: follow guidance' "$log" "$GUIDANCE"
out=$("$BIN" follow "$id" -e "$DEST" --config "$RUN/admin.json" --json 2>"$RUN/92-stderr"); code=$?
expect_code 'E: follow the request id' 0 "$code" "$out$(cat "$RUN/92-stderr")"
followed E "$RUN/state2/state.db" "$DEST" "$out"

# Case F: Ctrl-C ends the watch of a running deploy, and a second process with a read token follows it by its operation id to
# the end. The pre_deploy command holds the deploy until the scenario writes to its FIFO; whichever side comes first makes it.
read_token=$(api_token follow-read --scope read) || { fail 'F: create a read token' 'token create failed'; finish; }
case $read_token in
  bty."$PROJECT"."$ENVN".*) export KEDGR_FOLLOWREAD_TOKEN=$read_token ;;
  *) fail 'F: create a read token' 'no token in the answer'; finish ;;
esac
drops a 0
jq --arg project "$PROJECT" --arg env "$ENVN" --arg url "http://127.0.0.1:$port" \
  '.projects[$project].environments[$env] = {url: $url, token_env: "KEDGR_FOLLOWREAD_TOKEN"}' "$RUN/admin.json" > "$RUN/92-follow.json" ||
  { fail 'F: write the follower config' 'jq failed'; finish; }
{ base_manifest; cat <<'YML'
    hooks:
      pre_deploy:
        - run: ["sh", "-c", "mkfifo /tmp/go 2>/dev/null; read -r go < /tmp/go"]
YML
} | write_manifest
# A successful deploy trims the app's older operations, so their count says nothing. Each admission's audit row stays.
before=$(query "$STATE" 'SELECT coalesce(max(id),0) FROM audit')
record_deploy "$PROJECT" "$ENVN" web --version v1 --manifest-dir "$MAN" || { fail 'F: journal deploy names' 'record_deploy failed'; finish; }
python3 - "$BIN" "$PROJECT" "$ENVN" "$RUN/admin.json" "$RUN/92-follow.json" "$MAN" "$DOCKER_BIN" "$SOCK" "$E2E_ROOT/docker-config" "$RUN/92-follow.id" <<'PY'
import os, re, shlex, signal, subprocess, sys, threading, time
binary, project, env, admin, reader, manifest, docker, sock, docker_config, id_file = sys.argv[1:]
watchdog = 300
docker_env = {**os.environ, 'DOCKER_CONFIG': docker_config}
daemon = [docker, '--host', 'unix://' + sock]
children = []

def start(args, **kwargs):
    child = subprocess.Popen(args, stdout=subprocess.PIPE, text=True, **kwargs)
    children.append(child)
    return child

def read_until(child, wanted, what):
    # A failure-only bound: killing the child ends the read.
    timer = threading.Timer(watchdog, child.kill)
    timer.start()
    seen = ''
    try:
        for line in child.stdout:
            seen += line
            if wanted(line.strip()): return seen
    finally:
        timer.cancel()
    raise AssertionError(f'{what}: the process ended after printing {seen!r}')

try:
    since = time.time_ns()
    events = start([*daemon, 'events', '--since', f'{since // 10**9}.{since % 10**9:09d}', '--filter', 'type=container',
                    '--filter', 'event=start', '--filter', f'label=kedgr.environment={env}',
                    '--filter', f'label=kedgr.project={project}', '--filter', 'label=kedgr.oneoff=pre_hook',
                    '--format', '{{.Actor.ID}}'], env=docker_env)
    first = start([binary, 'deploy', '-e', env, '--config', admin, 'web', '--version', 'v1', '--manifest-dir', manifest],
                  stdin=subprocess.DEVNULL, stderr=subprocess.PIPE)
    # The watcher prints the operation's first event once it follows. From here the deploy is admitted, so the scenario's
    # cleanup finds it if a later step fails.
    read_until(first, lambda line: line == 'accepted', 'the first watcher')
    hook = read_until(events, bool, 'the pre_deploy container').strip()
    assert re.fullmatch('[0-9a-f]{64}', hook), f'the start event names the container {hook!r}'
    first.send_signal(signal.SIGINT)
    _, errors = first.communicate(timeout=watchdog)
    assert first.returncode == 130, f'the interrupted deploy exited {first.returncode}: {errors}'
    found = re.search(r'^watch interrupted; operation ([0-9a-f]{32}) may continue$', errors, re.M)
    assert found, f'no operation id in: {errors}'
    operation = found[1]
    hint = f'follow: kedgr follow {operation} -e {env} --project {project} --config {shlex.quote(admin)}'
    assert hint in errors.splitlines(), f'no line {hint!r} in: {errors}'
    follower = start([binary, 'follow', operation, '-e', env, '--config', reader], stderr=subprocess.PIPE)
    head = read_until(follower, lambda line: line == 'accepted', 'the follower')
    assert follower.poll() is None, 'the follower ended while the deploy was held'
    # Detached: the hook's end also ends an attached exec, which can then report a kill.
    subprocess.run([*daemon, 'exec', '-d', hook, 'sh', '-c', 'mkfifo /tmp/go 2>/dev/null; echo go > /tmp/go'],
                   env=docker_env, check=True, timeout=watchdog)
    out, errors = follower.communicate(timeout=watchdog)
    out = head + out
    assert follower.returncode == 0, f'the follower exited {follower.returncode}: {out}{errors}'
    assert f'id: {operation}' in out and 'state: succeeded' in out, f'the follower printed: {out}'
    with open(id_file, 'w') as f: f.write(operation)
finally:
    for child in children:
        if child.poll() is None: child.kill()
        child.wait()
PY
code=$?
expect_code 'F: a read token follows the interrupted deploy to success' 0 "$code"
expect_eq 'F: one operation admitted' 1 "$(query "$STATE" "SELECT count(*) FROM audit WHERE environment=? AND outcome='accepted' AND id>?" "$ENVN" "$before")"
expect_eq 'F: the followed operation succeeded' succeeded \
  "$(query "$STATE" 'SELECT state FROM operations WHERE environment=? AND id=?' "$ENVN" "$(cat "$RUN/92-follow.id" 2>/dev/null)")"
expect_eq 'F: follow sends no POST' 0 "$(grep -c . "$RUN/92-a.posts")"
finish
