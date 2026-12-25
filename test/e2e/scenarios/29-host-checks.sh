#!/bin/bash
# 29-host-checks proves the doctor's host checks on the real host. A container that Kedgr does not manage publishes a port on
# every address, so public_ports warns and names that port, and the doctor still exits 0 with the check not critical. The
# port leaves the detail once the container is gone. kedgr checks --cluster lists both host checks. reboot_required reports what the
# host's own reboot-required file says, and is left out on a host without the update notifier. Nothing is written on the host.
# oom_kills warns after a process is killed at its container's memory limit. Its counter belongs to the whole host, which other
# runs share, so the scenario never expects it to be ok or to count a certain number. undervoltage exists only on a Raspberry Pi.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

name="$PROJECT-$ENVN-public-port"
oom_name="$PROJECT-$ENVN-oom"
owner="$FIXTURE_ID.$(openssl rand -hex 8)"
# owned_container NAME: the ID of container NAME when this run created it.
owned_container() {
  d inspect --format '{{.Id}} {{index .Config.Labels "kedgr.e2e.fixture"}}' "$1" 2>/dev/null |
    awk -v owner="$owner" '$2 == owner { print $1 }'
}
cleanup() {
  local container id
  for container in "$name" "$oom_name"; do
    id=$(owned_container "$container") || continue
    if [ -n "$id" ]; then
      d rm -f "$id" >/dev/null || echo "could not remove the fixture $container" >&2
    fi
  done
}
trap cleanup EXIT

# port_busy PORT: true when a socket listens on PORT on any address. It reads the kernel's tables, as the agent does.
port_busy() {
  awk -v p="$(printf '%04X' "$1")" '$4 == "0A" { split($2, a, ":"); if (a[2] == p) found = 1 } END { exit !found }' /proc/net/tcp /proc/net/tcp6 2>/dev/null
}

# port_free PORT: true when nothing listens on PORT.
port_free() { ! port_busy "$1"; }

port=""
for _ in $(seq 1 50); do
  candidate=$((20000 + RANDOM % 20000))
  if port_free "$candidate"; then
    port=$candidate
    break
  fi
done
if [ -z "$port" ]; then
  fail "a free host port" "none found in 20000-39999"
  finish
fi

# 1. A container outside Kedgr publishes the port on every address. Its image is the e2e web image, already in the registry.
existing=$(d ps -aq --no-trunc --filter "name=^/${name}\$") || exit 1
[ -z "$existing" ] || { fail "create the public port fixture" "container name already exists"; finish; }
out=$(d run -d --name "$name" --label "kedgr.e2e.fixture=$owner" -p "0.0.0.0:$port:80" \
  --entrypoint sleep "$REG/e2e/web@$WEB_V1_DIGEST" 3600 2>&1); code=$?
expect_code "start the container that publishes $port on every address" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish
wait_for "port $port listening" port_busy "$port"

# 2. The doctor names the port as a warning, and still exits 0.
out=$(adm doctor 2>&1); code=$?
expect_code "doctor exits 0 with the public port warning" 0 "$code" "$out"
json=$(HOME="$RUN/doctor-no-copy" adm doctor --json 2>"$RUN/doctor-keycopy-stderr"); code=$?
expect_contains "doctor sends the key copy warning to stderr" "$(cat "$RUN/doctor-keycopy-stderr")" "warning: this machine has no saved copy of the current state key"
compact=${json//[[:space:]]/}
expect_code "doctor --json exits 0 with the public port warning" 0 "$code" "$json"
expect_contains "public_ports names the published port" "$json" "$port on 0.0.0.0 (published by container $name from image $REG/e2e/web)"
expect_contains "public_ports is a warning, not critical" "$compact" '"name":"public_ports","ok":false,"critical":false'
expect_contains "public_ports says a listening port is not proof of reachability" "$json" "not proof that it is reachable"

# 3. reboot_required follows the host's own file. Its check is left out where the host has no update notifier.
if [ -d /usr/share/update-notifier ]; then
  if [ -e /var/run/reboot-required ]; then
    want_reboot='"name":"reboot_required","ok":false,"critical":false'
  else
    want_reboot='"name":"reboot_required","ok":true,"critical":false'
  fi
  expect_contains "reboot_required reports the host's own reboot file" "$compact" "$want_reboot"
else
  expect_not_contains "reboot_required is left out on a host without the update notifier" "$compact" '"name":"reboot_required"'
fi

# 4. kedgr checks --cluster lists both host checks, since the monitor records them. The monitor lists a check after its first run, which
# follows its rebuild, so the scenario waits for the list as scenario 18 does.
listed() { adm checks --cluster --json | jq -e --arg name "$1" 'any(.[]; .name == $name)' >/dev/null; }

# wait_listed NAME SECONDS: waits until kedgr checks lists NAME.
wait_listed() {
  local i
  for i in $(seq 1 $(($2 / 3))); do
    listed "$1" && return 0
    sleep 3
  done
  return 1
}

if wait_listed public_ports 120; then
  pass "checks --cluster lists public_ports"
else
  fail "checks --cluster lists public_ports" "$(adm checks --cluster --json 2>&1)"
fi
if [ -d /usr/share/update-notifier ]; then
  if wait_listed reboot_required 120; then
    pass "checks --cluster lists reboot_required"
  else
    fail "checks --cluster lists reboot_required" "$(adm checks --cluster --json 2>&1)"
  fi
fi

# 5. Once the container is removed, its port is gone from the detail and the doctor still exits 0.
id=$(owned_container "$name")
[ -n "$id" ] || { fail "remove the container" "fixture ownership could not be verified"; finish; }
out=$(d rm -f "$id" 2>&1); code=$?
expect_code "remove the container" 0 "$code" "$out"
wait_for "port $port released" port_free "$port"
json=$(HOME="$RUN/doctor-no-copy" adm doctor --json 2>"$RUN/doctor-keycopy-stderr"); code=$?
expect_code "doctor exits 0 once the container is gone" 0 "$code" "$json"
expect_not_contains "public_ports no longer names the port" "$json" "$port on 0.0.0.0"

# 6. undervoltage follows the host's own sensor.
if grep -qx rpi_volt /sys/class/hwmon/hwmon*/name 2>/dev/null; then
  expect_contains "undervoltage is checked on a Raspberry Pi" "${json//[[:space:]]/}" '"name":"undervoltage"'
else
  expect_not_contains "undervoltage is left out on a host without the sensor" "${json//[[:space:]]/}" '"name":"undervoltage"'
fi

# 7. The kernel kills a process when its container outgrows its memory limit. Many small processes reach the limit at once,
# where one large allocation can swap for minutes. They end after 3 seconds if the daemon does not enforce the limit.
oom_detail() { jq -er '[.checks[] | select(.name == "oom_kills")] | select(length == 1) | .[0].detail' <<< "$1"; }
kill_count() { awk '$1 == "oom_kill" { print $2 }' /proc/vmstat; }
kills=$(kill_count)
[[ $kills =~ ^[0-9]+$ ]] || { fail "read the kernel's oom_kill counter" "not a number: '$kills'"; finish; }
existing=$(d ps -aq --no-trunc --filter "name=^/${oom_name}\$") || exit 1
[ -z "$existing" ] || { fail "create the memory fixture" "container name already exists"; finish; }
json=$(HOME="$RUN/doctor-no-copy" adm doctor --json 2>"$RUN/doctor-keycopy-stderr") && detail_before=$(oom_detail "$json") ||
  { fail "read oom_kills before the kill" "$json"; finish; }
out=$(D_TIMEOUT=60 d run --name "$oom_name" --label "kedgr.e2e.fixture=$owner" --memory 16m --memory-swap 16m --entrypoint sh \
  "$REG/e2e/web@$WEB_V1_DIGEST" -c 'i=0; while [ $i -lt 400 ]; do sleep 3 & i=$((i + 1)); done; wait' 2>&1); code=$?
# The kernel's counter decides, because it is what the check reads. Docker can miss the flag, and the exit code is 0 when only
# a child process was killed (#937).
if [ "$(kill_count)" -gt "$kills" ]; then
  pass "the kernel counts a memory kill"
else
  killed=$(d inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}}' "$oom_name" 2>&1)
  fail "the kernel counts a memory kill" "oom_kill stayed at $kills; docker run exited $code: $out; container state: $killed"
  finish
fi
json=$(HOME="$RUN/doctor-no-copy" adm doctor --json 2>"$RUN/doctor-keycopy-stderr"); code=$?
expect_code "doctor exits 0 with the oom_kills warning" 0 "$code" "$json"
expect_contains "oom_kills is a warning, not critical" "${json//[[:space:]]/}" '"name":"oom_kills","ok":false,"critical":false'
detail_after=$(oom_detail "$json") || { fail "read oom_kills after the kill" "$json"; finish; }
if [ "$detail_after" != "$detail_before" ]; then
  pass "the oom_kills detail changes with the kill"
else
  fail "the oom_kills detail changes with the kill" "still: $detail_after"
fi
expect_contains "oom_kills says where to look" "$json" "Run journalctl -k on the server to see which"

# oom_warned: true when the monitor has stored the warning. It runs the check every minute.
oom_warned() {
  adm checks --cluster --json | jq -e 'any(.[]; .name == "oom_kills" and .state == "warning" and (.detail | contains("ran out of memory: ")))' >/dev/null
}
for _ in $(seq 1 40); do
  oom_warned && break
  sleep 3
done
if oom_warned; then
  pass "checks --cluster shows the oom_kills warning"
else
  fail "checks --cluster shows the oom_kills warning" "$(adm checks --cluster --json 2>&1)"
fi

finish
