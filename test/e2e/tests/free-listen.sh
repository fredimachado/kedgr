#!/bin/bash
# A start refuses a listen address that another process holds, and a stop returns once its process has let go of it.
set -uo pipefail
dir=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d) || exit 1
export E2E_ROOT=$tmp
# shellcheck source=/dev/null
. "$dir/lib.sh"
mkdir -p "$RUN" "$LOG" "$E2E_ROOT/bin" "$tmp/other"

# The pids of the processes this script started. A pid file under $RUN names one it started too.
started=()
cleanup() {
  local file
  for file in "$RUN"/*.pid; do [ ! -f "$file" ] || started+=("$(cat "$file")"); done
  [ ${#started[@]} -eq 0 ] || kill -KILL "${started[@]}" 2>/dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT
die() { echo "FAIL: $*" >&2; exit 1; }

# Stands for every fake and the agent: it answers 200 to any request on -listen, or on the "listen" of --config.
cat >"$S3_BIN" <<'PY'
#!/usr/bin/python3
import http.server, json, sys
args = sys.argv
addr = args[args.index("-listen") + 1] if "-listen" in args else json.load(open(args[args.index("--config") + 1]))["listen"]
host, port = addr.rsplit(":", 1)


class OK(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_):
        pass


server = http.server.HTTPServer((host, int(port)), OK)
print(server.server_port, flush=True)
server.serve_forever()
PY
# On SIGTERM its command line empties at once, while another thread still holds the socket, as in a process that is exiting.
cat >"$tmp/linger" <<'PY'
#!/usr/bin/python3
import ctypes, os, signal, socket, sys, threading

listener = socket.create_server(("127.0.0.1", 0))


def linger():
    with open(sys.argv[1]) as release:
        release.readline()
    os._exit(0)


def leave(*_):
    ctypes.CDLL(None).pthread_exit(None)


threading.Thread(target=linger).start()
signal.signal(signal.SIGTERM, leave)
print(listener.getsockname()[1], flush=True)
while True:
    signal.pause()
PY
cp "$S3_BIN" "$BIN"
cp "$S3_BIN" "$tmp/other/agent"
chmod 755 "$S3_BIN" "$BIN" "$tmp/other/agent" "$tmp/linger"

# listen_as COMMAND [ARGS]: runs a listener that no pid file records, and sets pid and port once it listens.
listen_as() {
  local out
  exec {out}< <(exec "$@" 2>>"$LOG/listener.log")
  pid=$!
  started+=("$pid")
  read -r port <&"$out" || die "$1 did not listen"
  exec {out}<&-
}
# unheld PORT: the listeners were listed and none is on PORT.
unheld() {
  local listing
  listing=$(ss -Hltn "sport = :$1") && [ -z "$listing" ]
}
# free_port: sets port to one that was just listened on and is free again.
free_port() {
  listen_as "$S3_BIN" -listen 127.0.0.1:0
  kill "$pid" && wait "$pid" 2>/dev/null
}

# held WHAT ADDR_VARIABLE START HOST: START fails while another process listens on HOST, says which process, records
# nothing and leaves that process serving.
held() {
  local what=$1 variable=$2 start=$3 host=$4 output
  listen_as "$S3_BIN" -listen "$host:0" --token=FAKE_CANARY
  declare -g "$variable=127.0.0.1:$port"
  printf '{"listen":"127.0.0.1:%s"}\n' "$port" >"$RUN/agent.json"
  if output=$("$start" 2>&1); then die "$start started on a port that $host holds"; fi
  grep -Fxq "$what: 127.0.0.1:$port is already in use by pid $pid ($(readlink "/proc/$pid/exe"))" <<<"$output" ||
    die "$start said: $output"
  [[ $output != *FAKE_CANARY* ]] || die "$start printed an argument of the holder: $output"
  [ ! -e "$RUN/s3.pid" ] && [ ! -e "$RUN/agent.pid" ] || die "$start recorded a process it did not start"
  curl_local -f -o /dev/null "http://127.0.0.1:$port/" || die "$start stopped the process that holds the port"
  kill "$pid" && wait "$pid" 2>/dev/null
  echo "PASS $start refuses a port held on $host"
}
held fakes3 S3_LISTEN start_s3 127.0.0.1
held fakes3 S3_LISTEN start_s3 0.0.0.0
held kedgr AGENT_LISTEN start_agent 127.0.0.1

listen_as "$S3_BIN" -listen 127.0.0.1:0
AGENT_LISTEN=127.0.0.1:$port
for config in '{}' '{"listen":""}' 'not json' ''; do
  printf '%s' "$config" >"$RUN/agent.json"
  if output=$(start_agent 2>&1); then die "start_agent started with the configuration '$config'"; fi
  grep -Fxq "kedgr: cannot read listen from $RUN/agent.json" <<<"$output" || die "start_agent said: $output"
  [ ! -e "$RUN/agent.pid" ] || die 'start_agent recorded a process it did not start'
done
kill "$pid" && wait "$pid" 2>/dev/null
echo 'PASS start_agent refuses a configuration with no readable listen address'

# A free port starts, and starts again after a stop: a closed connection is not a listener.
free_port
# shellcheck disable=SC2034 # start_s3 reads it
S3_LISTEN=127.0.0.1:$port
for round in first second; do
  start_s3 || die "the $round start on a free port failed"
  stop_s3 || die "the $round stop failed"
  unheld "$port" || die "the port is still held after the $round stop"
done
echo 'PASS a free port starts and restarts'

mkfifo "$tmp/release" || die 'cannot make the release FIFO'
exec {release}<>"$tmp/release"
listen_as "$tmp/linger" "$tmp/release"
printf '%s\n' "$pid" >"$RUN/linger.pid"
# stop_proc sleeps between its checks. The process is released at the second sleep that finds its command line already
# empty, which a stop that trusts the command line never reaches.
empty=0
# shellcheck disable=SC2329 # await_end calls it
sleep() {
  if [ -z "$(tr -d '\0' <"/proc/$pid/cmdline")" ]; then
    empty=$((empty + 1))
    [ "$empty" -ne 2 ] || echo >&"$release"
  fi
  command sleep "$@"
}
stop_proc "$RUN/linger.pid" "$tmp/linger" || die 'stop_proc failed'
unset -f sleep
unheld "$port" || die 'stop_proc returned while the process still listened'
echo 'PASS stop_proc returns once the process has ended'

# A scenario may run another build as the fixture's agent.
free_port
AGENT_LISTEN=127.0.0.1:$port
printf '{"listen":"%s"}\n' "$AGENT_LISTEN" >"$RUN/agent.json"
BIN=$tmp/other/agent start_agent || die 'the other build did not start'
stop_agent || die 'stop_agent failed'
unheld "$port" || die 'stop_agent left the other build running'
echo 'PASS stop_agent stops an agent of another build'
