#!/bin/bash
# 112-per-server proves placement.per_server: N with every_server: true on a real three-server Swarm:
# s1 runs the agent without a tier label; s2 (a2) and s3 (a3) carry tier=api.
# Step 0 verifies offline config validate refusals (unit-name clash and per_server without every_server).
# Step 1 deploys per_server: 2 v1 and checks services, Mode.Global, healthy containers, s1 absence, ps and describe.
# Step 2 proves start-first health-before-die and sequential unit order across v2, v1 and restart without replacing services.
# Step 3 raises to per_server: 3 (dry-run note, then deploy) keeping svc1/svc2 IDs.
# Step 4 lowers to per_server: 1 and checks service remove events and die-after-healthy order.
# Step 5 proves a failing health check with start_attempts: 1 pauses at the first failed start, keeps each server's unit-1 container running, leaves unit 2 untouched, and keeps both units healthy on v1.
# Step 6 proves kedgr scale is refused with the new text and leaves both service versions unchanged.
# Step 7 proves web-web answers over HTTP and tasks.web-web resolves to the exact four container addresses on the overlay.
# Step 8 removes web and proves complete listing shows no service named $svc1*.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

TWO_SERVERS_NAME="per-server"
. "$(dirname "$0")/../two-servers.sh"
# two-servers.sh already isolates HOME; run.sh looks for this line in every scenario that runs setup.
export HOME="$FS_HOME"
. "$(dirname "$0")/../every-server-swarm.sh"

declare -a watch_pids=()
declare -A owned_containers=()
declare -A watch_pid_by_server=()
declare -A watch_file_by_server=()
declare -A watch_err_by_server=()
watch_t0=""

remove_owned_container() {
  local srv=$1 cid=$2 key
  [ -n "$cid" ] || return 0
  key="$srv|$cid"
  if inside "$srv" docker rm -f "$cid" >/dev/null 2>&1 </dev/null; then
    unset 'owned_containers[$key]'
  fi
}

per_server_cleanup() {
  local rc=$? pid entry srv cid
  trap - EXIT
  for pid in "${watch_pids[@]}"; do
    kill "$pid" >/dev/null 2>&1 || :
    wait "$pid" >/dev/null 2>&1 || :
  done
  for entry in "${!owned_containers[@]}"; do
    srv=${entry%%|*}
    cid=${entry#*|}
    inside "$srv" docker rm -f "$cid" >/dev/null 2>&1 </dev/null || :
  done
  two_servers_cleanup "$rc"
}
trap per_server_cleanup EXIT

svc1="$PROJECT-$ENVN-web-web"
svc2="$svc1-2"
svc3="$svc1-3"

# list_web_services: complete listing of services on s1 whose name starts with $svc1, sorted.
list_web_services() {
  local all
  all=$(complete_listing inside "$s1" docker service ls --format '{{.Name}}') || return 1
  if [ -z "$all" ]; then
    return 0
  fi
  awk -v p="$svc1" 'index($0, p) == 1' <<<"$all" | sort
}

# one_healthy_container_id SERVER SVC: asserts exactly one running healthy container for SVC on SERVER and prints its ID.
one_healthy_container_id() {
  local server=$1 target_svc=$2 ids healthy
  ids=$(one_container_id "$server" "$target_svc") || return 1
  [ -n "$ids" ] || return 1
  healthy=$(complete_listing inside "$server" docker ps -q --no-trunc \
    --filter "label=com.docker.swarm.service.name=$target_svc" --filter health=healthy) || return 1
  [ "$healthy" = "$ids" ] || return 1
  printf '%s' "$ids"
}

# stop_one_watcher PID: stops one background docker events watcher and reaps it.
stop_one_watcher() {
  local pid=$1
  [ -n "$pid" ] || return 0
  kill "$pid" >/dev/null 2>&1 || :
  wait "$pid" >/dev/null 2>&1 || :
}

# start_event_watchers TAG: starts streaming container-event watchers on s2 and s3 from a timestamp taken before
# the action, so long event windows never lose events to Docker's 256-event replay buffer.
start_event_watchers() {
  local tag=$1 server evfile errfile pid
  watch_t0=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
  watch_pid_by_server=()
  watch_file_by_server=()
  watch_err_by_server=()
  for server in "$s2" "$s3"; do
    evfile="$LOG/per-server-${tag}-${server}.events"
    errfile="$private/watch-${tag}-${server}.err"
    : >"$evfile" || die "cannot create $evfile"
    : >"$errfile" || die "cannot create $errfile"
    inside "$server" docker events --since "$watch_t0" --filter type=container \
      --format '{{.Action}} {{.Actor.ID}} {{or (index .Actor.Attributes "com.docker.swarm.service.name") (index .Actor.Attributes "name")}}' \
      >"$evfile" 2>"$errfile" </dev/null &
    pid=$!
    watch_pid_by_server[$server]=$pid
    watch_file_by_server[$server]=$evfile
    watch_err_by_server[$server]=$errfile
    watch_pids+=("$pid")
  done
}

# finish_event_watchers LABEL TAG: emits one throwaway marker container on each server, waits for its die event in
# the server's watcher file (proving the stream covered the whole window), then stops the watcher and checks stderr.
finish_event_watchers() {
  local label=$1 tag=$2 server srv_tag pid evfile errfile mark existing mark_cid marker_line ok=0
  for server in "$s2" "$s3"; do
    if [ "$server" = "$s2" ]; then srv_tag="s2"; else srv_tag="s3"; fi
    pid=${watch_pid_by_server[$server]:-}
    evfile=${watch_file_by_server[$server]:-}
    errfile=${watch_err_by_server[$server]:-}
    mark="$PROJECT-$ENVN-mark-${tag}-${srv_tag}-${nonce}"

    existing=$(complete_listing inside "$server" docker ps -aq --no-trunc --filter "name=^/${mark}\$") || {
      stop_one_watcher "$pid"
      fail "$label ($server): list containers before marker $mark" "listing failed"
      ok=1
      continue
    }
    if [ -n "$existing" ]; then
      stop_one_watcher "$pid"
      fail "$label ($server): marker container $mark does not pre-exist" "already exists: $existing"
      ok=1
      continue
    fi

    mark_cid=$(inside "$server" docker create --name "$mark" --entrypoint true "$REG/e2e/web@$WEB_V1_DIGEST" </dev/null) || {
      stop_one_watcher "$pid"
      fail "$label ($server): create marker container $mark" "docker create failed"
      ok=1
      continue
    }
    if [ -z "$mark_cid" ]; then
      stop_one_watcher "$pid"
      fail "$label ($server): create marker container $mark" "empty container ID"
      ok=1
      continue
    fi
    owned_containers["$server|$mark_cid"]=1
    if ! inside "$server" docker start -a "$mark_cid" >/dev/null </dev/null; then
      remove_owned_container "$server" "$mark_cid"
      stop_one_watcher "$pid"
      fail "$label ($server): start marker container $mark ($mark_cid)" "docker start failed"
      ok=1
      continue
    fi
    remove_owned_container "$server" "$mark_cid"

    marker_seen() { grep -Fxq "die ${mark_cid} ${mark}" "$evfile"; }
    if wait_for "$label ($server) marker $mark" marker_seen; then
      marker_line=$(grep -m1 -Fx "die ${mark_cid} ${mark}" "$evfile")
      stop_one_watcher "$pid"
      if [ -s "$errfile" ]; then
        fail "$label ($server): watcher closed cleanly without stderr" "$(cat "$errfile")"
        ok=1
      else
        pass "$label ($server): watcher closed by marker ($marker_line)"
      fi
    else
      stop_one_watcher "$pid"
      fail "$label ($server): watcher saw marker $mark" "marker never appeared in $evfile"
      detail_block "$(cat "$evfile" "$errfile" 2>/dev/null)"
      ok=1
    fi
  done
  return "$ok"
}

write_per_server_manifest() {
  local per_server=$1 health_mode=${2:-ok} timeout=${3:-} health_test deploy_block="" entrypoint_line=""
  if [ "$health_mode" = fail ]; then
    health_test='["CMD", "false"]'
    entrypoint_line='        entrypoint: ["sh", "-c", "trap '\''exit 3'\'' TERM QUIT; tail -f /dev/null & wait"]'$'\n'
  else
    health_test='["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"]'
  fi
  if [ -n "$timeout" ]; then
    deploy_block=$(printf '    deploy:\n      deploy_timeout: %s\n      start_attempts: 1' "$timeout")$'\n'
  fi
  cat >"$mdir/kedgr.yml" <<YML
project: $PROJECT
servers:
  s1:
    ssh: ops@$s1
    address: $ip1
    agent: true
  a2:
    ssh: ops@$s2
    address: $ip2
  a3:
    ssh: ops@$s3
    address: $ip3
apps:
  web:
    kind: image
    image: $REG/e2e/web
${deploy_block}    placement:
      every_server: true
      per_server: $per_server
      labels:
        tier: api
    roles:
      web:
${entrypoint_line}        health:
          test: $health_test
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
}

# check_units_start_first LABEL "SVC..." ACTION...: proves that for every listed unit on both s2 and s3 the action
# starts exactly one new container (distinct from old), logs health_status: healthy <new> before die <old>, leaves only
# <new> running afterwards, and logs health_status: healthy <new of unit k> before start <new of unit k+1> in one stream.
check_units_start_first() {
  local label=$1 svcs_str=$2
  shift 2
  local -a svcs
  read -r -a svcs <<<"$svcs_str"
  local -A old_ids=()
  local svc server cid out code tag evfile events
  local start_count new_id start_line healthy_line die_line after_id prev_healthy_line prev_svc

  for svc in "${svcs[@]}"; do
    for server in "$s2" "$s3"; do
      cid=$(one_container_id "$server" "$svc") || { fail "$label: record old container ($svc on $server)" "expected 1 running container"; return; }
      [ -n "$cid" ] || { fail "$label: record old container ($svc on $server)" "empty container ID"; return; }
      old_ids["$svc|$server"]=$cid
    done
  done

  tag=$(printf '%s' "$label" | tr ' /:' '---')
  start_event_watchers "$tag"
  out=$("$@" </dev/null 2>&1); code=$?
  printf '%s\n' "$out" >"$LOG/per-server-${tag}.out"
  if ! finish_event_watchers "$label" "$tag"; then
    expect_code "$label: action exits 0" 0 "$code" "$out"
    return
  fi
  expect_code "$label: action exits 0" 0 "$code" "$out"
  [ "$code" -eq 0 ] || return

  for server in "$s2" "$s3"; do
    evfile=${watch_file_by_server[$server]}
    events=$(cat "$evfile") || { fail "$label ($server): read watched events" "cannot read $evfile"; continue; }

    prev_healthy_line=""
    prev_svc=""
    for svc in "${svcs[@]}"; do
      cid=${old_ids["$svc|$server"]}
      start_count=$(awk -v s="$svc" '$1 == "start" && NF == 3 && $3 == s { c++ } END { print c + 0 }' <<<"$events")
      if [ "$start_count" -ne 1 ]; then
        fail "$label ($server $svc): exactly one start event" "got $start_count start events"
        detail_block "$events"
        prev_healthy_line=""
        continue
      fi
      new_id=$(awk -v s="$svc" '$1 == "start" && NF == 3 && $3 == s { print $2; exit }' <<<"$events")
      if [ -z "$new_id" ] || [ "$new_id" = "$cid" ]; then
        fail "$label ($server $svc): new container differs from old" "old='$cid' new='$new_id'"
        detail_block "$events"
        prev_healthy_line=""
        continue
      fi

      start_line=$(awk -v target="start $new_id $svc" '$0 == target { print NR; exit }' <<<"$events")
      healthy_line=$(awk -v target="health_status: healthy $new_id $svc" '$0 == target { print NR; exit }' <<<"$events")
      die_line=$(awk -v target="die $cid $svc" '$0 == target { print NR; exit }' <<<"$events")
      if [ -n "$healthy_line" ] && [ -n "$die_line" ] && [ "$healthy_line" -lt "$die_line" ]; then
        pass "$label ($server $svc): healthy($new_id)@$healthy_line before die($cid)@$die_line"
      else
        fail "$label ($server $svc): health_status: healthy <new> before die <old>" \
          "healthy_line='${healthy_line:-missing}' die_line='${die_line:-missing}' old=$cid new=$new_id"
        detail_block "$events"
      fi

      if [ -n "$prev_svc" ]; then
        if [ -n "$prev_healthy_line" ] && [ -n "$start_line" ] && [ "$prev_healthy_line" -lt "$start_line" ]; then
          pass "$label ($server): unit order $prev_svc healthy@$prev_healthy_line before $svc start@$start_line"
        else
          fail "$label ($server): unit order $prev_svc healthy before $svc start" \
            "prev_healthy='${prev_healthy_line:-missing}' cur_start='${start_line:-missing}'"
          detail_block "$events"
        fi
      fi

      after_id=$(one_container_id "$server" "$svc") || { fail "$label ($server $svc): running container after" "expected 1 running container"; prev_healthy_line=$healthy_line; prev_svc=$svc; continue; }
      [ -n "$after_id" ] || { fail "$label ($server $svc): running container after" "empty container ID"; prev_healthy_line=$healthy_line; prev_svc=$svc; continue; }
      expect_eq "$label ($server $svc): running container after equals new ID" "$new_id" "$after_id"

      prev_healthy_line=$healthy_line
      prev_svc=$svc
    done
  done
}

# Step 0: offline config validate refusals (unit-name clash and per_server without every_server).
clash_dir="$private/validate-clash"
mkdir -p "$clash_dir" || die "cannot make clash manifest dir"
cat >"$clash_dir/kedgr.yml" <<YML
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    roles:
      web:
        placement:
          every_server: true
          per_server: 2
      web-2:
        placement:
          every_server: true
YML
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$clash_dir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s0-clash.out"
expect_code "step 0: unit-name clash exits 1" 1 "$code" "$out"
expect_contains "step 0: unit-name clash carries exact text" "$out" \
  "network name $svc2 is shared by roles web/web and web/web-2"

needs_dir="$private/validate-needs-every"
mkdir -p "$needs_dir" || die "cannot make needs-every manifest dir"
cat >"$needs_dir/kedgr.yml" <<YML
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    placement:
      per_server: 2
    roles:
      web: {}
YML
out=$("$BIN" config validate -e "$ENVN" --manifest-dir "$needs_dir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s0-needs-every.out"
expect_code "step 0: per_server without every_server exits 1" 1 "$code" "$out"
expect_contains "step 0: per_server without every_server carries exact text" "$out" \
  "apps.web.placement.per_server: per_server needs every_server: true"

# Step 1: set up the agent and deploy per_server: 2, v1.
write_per_server_manifest 2
setup_every_server_agent "per-server"

out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s1-deploy.out"
expect_code "step 1: deploy per_server: 2 v1 succeeds" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

svcs_s1=$(list_web_services) || die "cannot list web services after step 1"
expect_eq "step 1: services named $svc1* are exactly svc1 and svc2" "$(printf '%s\n%s' "$svc1" "$svc2")" "$svcs_s1"

for s in "$svc1" "$svc2"; do
  spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$s") || die "cannot inspect $s spec"
  expect_eq "step 1: $s is Mode.Global without Mode.Replicated" true \
    "$(jq -r '(.Mode.Global != null) and (.Mode.Replicated == null)' <<<"$spec")"
  for srv in "$s2" "$s3"; do
    cid=$(one_healthy_container_id "$srv" "$s") || { fail "step 1: one healthy container for $s on $srv" "missing or unhealthy"; continue; }
    pass "step 1: one healthy container for $s on $srv ($cid)"
  done
  s1_cids=$(complete_listing inside "$s1" docker ps -q --filter "label=com.docker.swarm.service.name=$s") || die "cannot list $s containers on s1"
  expect_eq "step 1: no $s container runs on s1" "" "$s1_cids"
done

ps_json=$(cli ps --json </dev/null) || die "step 1: ps --json failed"
printf '%s\n' "$ps_json" >"$LOG/per-server-s1-ps.json"
expect_eq "step 1: ps --json reports 4/4/true/2" "4/4/true/2" \
  "$(jq -r '.[] | select(.app_key == "web") | .roles[0] | "\(.running)/\(.desired)/\(.every_server)/\(.per_server)"' <<<"$ps_json")"

ps_text=$(cli ps </dev/null 2>&1); code=$?
printf '%s\n' "$ps_text" >"$LOG/per-server-s1-ps.txt"
expect_code "step 1: kedgr ps exits 0" 0 "$code" "$ps_text"
expect_contains "step 1: kedgr ps shows 4/4 (2 per server)" "$ps_text" "4/4 (2 per server)"

desc_text=$(cli describe web </dev/null 2>&1); code=$?
printf '%s\n' "$desc_text" >"$LOG/per-server-s1-describe.txt"
expect_code "step 1: kedgr describe web exits 0" 0 "$code" "$desc_text"
expect_contains "step 1: kedgr describe web shows per_server: 2" "$desc_text" "per_server: 2"

# Step 2: redeploy v2, redeploy v1, restart — each through check_units_start_first; service IDs unchanged.
id1_s2_before=$(service_id "$svc1") || die "cannot read svc1 ID before step 2"
[ -n "$id1_s2_before" ] || die "empty svc1 ID before step 2"
id2_s2_before=$(service_id "$svc2") || die "cannot read svc2 ID before step 2"
[ -n "$id2_s2_before" ] || die "empty svc2 ID before step 2"

check_units_start_first "step 2 redeploy v2" "$svc1 $svc2" cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir"
check_units_start_first "step 2 redeploy v1" "$svc1 $svc2" cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir"
check_units_start_first "step 2 restart" "$svc1 $svc2" cli restart web

id1_s2_after=$(service_id "$svc1") || die "cannot read svc1 ID after step 2"
[ -n "$id1_s2_after" ] || die "empty svc1 ID after step 2"
id2_s2_after=$(service_id "$svc2") || die "cannot read svc2 ID after step 2"
[ -n "$id2_s2_after" ] || die "empty svc2 ID after step 2"
expect_eq "step 2: svc1 ID unchanged across three updates" "$id1_s2_before" "$id1_s2_after"
expect_eq "step 2: svc2 ID unchanged across three updates" "$id2_s2_before" "$id2_s2_after"

# Step 3: set per_server: 3, deploy --dry-run, then deploy v2.
id1_s3_before=$(service_id "$svc1") || die "cannot read svc1 ID before step 3"
[ -n "$id1_s3_before" ] || die "empty svc1 ID before step 3"
id2_s3_before=$(service_id "$svc2") || die "cannot read svc2 ID before step 3"
[ -n "$id2_s3_before" ] || die "empty svc2 ID before step 3"
hist_s3_before=$(cli history web --json </dev/null) || die "cannot read web history before step 3 dry-run"
[ -n "$hist_s3_before" ] || die "empty web history before step 3 dry-run"
hist_s3_before=$(jq -cS '.' <<<"$hist_s3_before") || die "invalid web history JSON before step 3 dry-run"

write_per_server_manifest 3
out=$(cli deploy web --dry-run --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s3-dryrun.out"
expect_code "step 3: deploy --dry-run for per_server: 3 exits 0" 0 "$code" "$out"
expect_contains "step 3: dry-run notes adding svc3" "$out" "role web: per_server 3 adds $svc3"

svcs_s3_dry=$(list_web_services) || die "cannot list web services after step 3 dry-run"
expect_eq "step 3: dry-run creates no new service" "$(printf '%s\n%s' "$svc1" "$svc2")" "$svcs_s3_dry"
hist_s3_after=$(cli history web --json </dev/null) || die "cannot read web history after step 3 dry-run"
[ -n "$hist_s3_after" ] || die "empty web history after step 3 dry-run"
hist_s3_after=$(jq -cS '.' <<<"$hist_s3_after") || die "invalid web history JSON after step 3 dry-run"
expect_eq "step 3: dry-run records no operation in history" "$hist_s3_before" "$hist_s3_after"

out=$(cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s3-deploy.out"
expect_code "step 3: deploy per_server: 3 v2 succeeds" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

svcs_s3=$(list_web_services) || die "cannot list web services after step 3 deploy"
expect_eq "step 3: services are exactly svc1, svc2, svc3" "$(printf '%s\n%s\n%s' "$svc1" "$svc2" "$svc3")" "$svcs_s3"

id1_s3_after=$(service_id "$svc1") || die "cannot read svc1 ID after step 3"
[ -n "$id1_s3_after" ] || die "empty svc1 ID after step 3"
id2_s3_after=$(service_id "$svc2") || die "cannot read svc2 ID after step 3"
[ -n "$id2_s3_after" ] || die "empty svc2 ID after step 3"
expect_eq "step 3: svc1 ID unchanged when raising to 3" "$id1_s3_before" "$id1_s3_after"
expect_eq "step 3: svc2 ID unchanged when raising to 3" "$id2_s3_before" "$id2_s3_after"

for srv in "$s2" "$s3"; do
  cid=$(one_healthy_container_id "$srv" "$svc3") || { fail "step 3: one healthy svc3 container on $srv" "missing or unhealthy"; continue; }
  pass "step 3: one healthy svc3 container on $srv ($cid)"
done
s1_svc3=$(complete_listing inside "$s1" docker ps -q --filter "label=com.docker.swarm.service.name=$svc3") || die "cannot list svc3 containers on s1"
expect_eq "step 3: no svc3 container runs on s1" "" "$s1_svc3"

ps_text=$(cli ps </dev/null 2>&1); code=$?
printf '%s\n' "$ps_text" >"$LOG/per-server-s3-ps.txt"
expect_code "step 3: kedgr ps exits 0" 0 "$code" "$ps_text"
expect_contains "step 3: kedgr ps shows 6/6 (3 per server)" "$ps_text" "6/6 (3 per server)"

# Step 4: set per_server: 1, deploy v1; wait for surplus containers to stop before closing watchers.
id1_s4_before=$(service_id "$svc1") || die "cannot read svc1 ID before step 4"
[ -n "$id1_s4_before" ] || die "empty svc1 ID before step 4"
old_s1_s2=$(one_container_id "$s2" "$svc1") || die "cannot record svc1 container on s2 before step 4"
[ -n "$old_s1_s2" ] || die "empty svc1 container on s2 before step 4"
old_s1_s3=$(one_container_id "$s3" "$svc1") || die "cannot record svc1 container on s3 before step 4"
[ -n "$old_s1_s3" ] || die "empty svc1 container on s3 before step 4"
old_s3_s2=$(one_container_id "$s2" "$svc3") || die "cannot record svc3 container on s2 before step 4"
[ -n "$old_s3_s2" ] || die "empty svc3 container on s2 before step 4"
old_s3_s3=$(one_container_id "$s3" "$svc3") || die "cannot record svc3 container on s3 before step 4"
[ -n "$old_s3_s3" ] || die "empty svc3 container on s3 before step 4"

write_per_server_manifest 1
start_event_watchers "s4"
s4_since=$watch_t0
out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
s4_until=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
printf '%s\n' "$out" >"$LOG/per-server-s4-deploy.out"
expect_code "step 4: deploy per_server: 1 v1 succeeds" 0 "$code" "$out"
if [ "$code" -ne 0 ]; then
  finish_event_watchers "step 4" "s4" || :
  finish
fi

surplus_containers_gone() {
  local srv s cids
  for srv in "$s2" "$s3"; do
    for s in "$svc2" "$svc3"; do
      cids=$(complete_listing inside "$srv" docker ps -q --filter "label=com.docker.swarm.service.name=$s") || return 1
      [ -z "$cids" ] || return 1
    done
  done
  return 0
}
if wait_for "step 4 surplus containers stopped on s2 and s3" surplus_containers_gone; then
  pass "step 4: surplus containers of svc2 and svc3 stopped on s2 and s3"
else
  fail "step 4: surplus containers of svc2 and svc3 stopped on s2 and s3" "timed out waiting for surplus containers to stop"
fi

if finish_event_watchers "step 4" "s4"; then
  for srv in "$s2" "$s3"; do
    if [ "$srv" = "$s2" ]; then old_s1=$old_s1_s2; old_s3=$old_s3_s2; else old_s1=$old_s1_s3; old_s3=$old_s3_s3; fi
    events=$(cat "${watch_file_by_server[$srv]}") || die "cannot read watched events on $srv in step 4"
    new_s1=$(awk -v s="$svc1" '$1 == "start" && NF == 3 && $3 == s { print $2; exit }' <<<"$events")
    if [ -z "$new_s1" ] || [ "$new_s1" = "$old_s1" ]; then
      fail "step 4 ($srv): new svc1 container started" "old='$old_s1' new='$new_s1'"
      detail_block "$events"
      continue
    fi
    healthy_s1_line=$(awk -v target="health_status: healthy $new_s1 $svc1" '$0 == target { print NR; exit }' <<<"$events")
    die_s3_line=$(awk -v target="die $old_s3 $svc3" '$0 == target { print NR; exit }' <<<"$events")
    if [ -n "$healthy_s1_line" ] && [ -n "$die_s3_line" ] && [ "$healthy_s1_line" -lt "$die_s3_line" ]; then
      pass "step 4 ($srv): svc1 healthy($new_s1)@$healthy_s1_line before svc3 die($old_s3)@$die_s3_line"
    else
      fail "step 4 ($srv): svc3 die after svc1 healthy" \
        "healthy_s1='${healthy_s1_line:-missing}' die_s3='${die_s3_line:-missing}' new_s1=$new_s1 old_s3=$old_s3"
      detail_block "$events"
    fi
  done
fi

rm_events=$(complete_listing inside "$s1" docker events --since "$s4_since" --until "$s4_until" \
  --filter type=service --filter event=remove --format '{{index .Actor.Attributes "name"}}') || die "cannot list service remove events in step 4"
printf '%s\n' "$rm_events" >"$LOG/per-server-s4-service-remove.events"
rm_sorted=$(printf '%s\n' "$rm_events" | awk 'NF' | sort)
expect_eq "step 4: service remove events name exactly svc2 and svc3" "$(printf '%s\n%s' "$svc2" "$svc3")" "$rm_sorted"

svcs_s4=$(list_web_services) || die "cannot list web services after step 4"
expect_eq "step 4: services are exactly svc1" "$svc1" "$svcs_s4"
id1_s4_after=$(service_id "$svc1") || die "cannot read svc1 ID after step 4"
[ -n "$id1_s4_after" ] || die "empty svc1 ID after step 4"
expect_eq "step 4: svc1 ID unchanged when lowering to 1" "$id1_s4_before" "$id1_s4_after"

ps_text=$(cli ps </dev/null 2>&1); code=$?
printf '%s\n' "$ps_text" >"$LOG/per-server-s4-ps.txt"
expect_code "step 4: kedgr ps exits 0" 0 "$code" "$ps_text"
expect_contains "step 4: kedgr ps shows 2/2 (one per server)" "$ps_text" "2/2 (one per server)"

# Step 5: deploy per_server: 2 v1, then deploy v2 with a failing health check; prove Swarm pauses at the first
# failed start so each server keeps its recorded unit-1 container, unit 2 stays untouched, and both units are healthy on v1.
write_per_server_manifest 2
out=$(cli deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s5-deploy-v1.out"
expect_code "step 5: deploy per_server: 2 v1 succeeds" 0 "$code" "$out"
[ "$code" -eq 0 ] || finish

s5_c1_s2=$(one_container_id "$s2" "$svc1") || die "cannot record svc1 on s2 before step 5 failure"
[ -n "$s5_c1_s2" ] || die "empty svc1 on s2 before step 5 failure"
s5_c1_s3=$(one_container_id "$s3" "$svc1") || die "cannot record svc1 on s3 before step 5 failure"
[ -n "$s5_c1_s3" ] || die "empty svc1 on s3 before step 5 failure"
printf '  info step 5 before unit 1: s2=%s s3=%s\n' "$s5_c1_s2" "$s5_c1_s3"
s5_c2_s2=$(one_container_id "$s2" "$svc2") || die "cannot record svc2 on s2 before step 5 failure"
[ -n "$s5_c2_s2" ] || die "empty svc2 on s2 before step 5 failure"
s5_c2_s3=$(one_container_id "$s3" "$svc2") || die "cannot record svc2 on s3 before step 5 failure"
[ -n "$s5_c2_s3" ] || die "empty svc2 on s3 before step 5 failure"
s5_id1_before=$(service_id "$svc1") || die "cannot record svc1 ID before step 5 failure"
[ -n "$s5_id1_before" ] || die "empty svc1 ID before step 5 failure"
s5_id2_before=$(service_id "$svc2") || die "cannot record svc2 ID before step 5 failure"
[ -n "$s5_id2_before" ] || die "empty svc2 ID before step 5 failure"
s5_ver2_before=$(service_version "$svc2") || die "cannot record svc2 version before step 5 failure"
[ -n "$s5_ver2_before" ] || die "empty svc2 version before step 5 failure"

failed_version_gone_on() {
  local server=$1 target_svc=$2 ids id img
  ids=$(complete_listing inside "$server" docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$target_svc") || return 1
  for id in $ids; do
    img=$(complete_listing inside "$server" docker inspect --format '{{.Config.Image}}' "$id") || return 1
    case "$img" in
      *"$WEB_V2_DIGEST"*) return 1 ;;
    esac
  done
  return 0
}

write_per_server_manifest 2 fail 25s
start_event_watchers "s5"
out=$(cli deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$mdir" </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s5-deploy-fail.out"
expect_code "step 5: failing health check deploy exits 1" 1 "$code" "$out"
expect_contains "step 5: failing deploy reports rolled_back state" "$out" "state: rolled_back"
expect_contains "step 5: failing deploy reports rolled-back text" "$out" "error: rollout failed and was cleaned up"
expect_contains "step 5: failing deploy gives up after 1 failed starts" "$out" "gave up after 1 failed starts"

for srv in "$s2" "$s3"; do
  if wait_for "step 5 ($srv): no container of the failed version runs" failed_version_gone_on "$srv" "$svc1"; then
    pass "step 5 ($srv): no container of the failed version runs"
  else
    fail "step 5 ($srv): no container of the failed version runs" "timed out waiting for failed version to exit"
  fi
done

if finish_event_watchers "step 5" "s5"; then
  for srv in "$s2" "$s3"; do
    events=$(cat "${watch_file_by_server[$srv]}") || die "cannot read watched events on $srv in step 5"
    for recorded in "$s5_c1_s2" "$s5_c1_s3"; do
      die_hit=$(awk -v id="$recorded" '$1 == "die" && $2 == id { print; exit }' <<<"$events")
      expect_eq "step 5 ($srv): no die event for recorded unit-1 container $recorded" "" "$die_hit"
    done
    for recorded in "$s5_c2_s2" "$s5_c2_s3"; do
      die_hit=$(awk -v id="$recorded" '$1 == "die" && $2 == id { print; exit }' <<<"$events")
      expect_eq "step 5 ($srv): no die event for recorded unit-2 container $recorded" "" "$die_hit"
    done
  done
fi

s5_c1_s2_after=$(one_container_id "$s2" "$svc1") || { fail "step 5: svc1 on s2 running after rollback" "expected 1 running container"; s5_c1_s2_after=""; }
[ -n "$s5_c1_s2_after" ] || fail "step 5: svc1 on s2 running after rollback" "empty container ID"
expect_eq "step 5: svc1 on s2 still runs recorded ID" "$s5_c1_s2" "$s5_c1_s2_after"

s5_c1_s3_after=$(one_container_id "$s3" "$svc1") || { fail "step 5: svc1 on s3 running after rollback" "expected 1 running container"; s5_c1_s3_after=""; }
[ -n "$s5_c1_s3_after" ] || fail "step 5: svc1 on s3 running after rollback" "empty container ID"
expect_eq "step 5: svc1 on s3 still runs recorded ID" "$s5_c1_s3" "$s5_c1_s3_after"
printf '  info step 5 after unit 1: s2=%s s3=%s\n' "$s5_c1_s2_after" "$s5_c1_s3_after"

s5_c2_s2_after=$(one_container_id "$s2" "$svc2") || { fail "step 5: svc2 on s2 running after rollback" "expected 1 running container"; s5_c2_s2_after=""; }
[ -n "$s5_c2_s2_after" ] || fail "step 5: svc2 on s2 running after rollback" "empty container ID"
expect_eq "step 5: svc2 on s2 still runs recorded ID" "$s5_c2_s2" "$s5_c2_s2_after"

s5_c2_s3_after=$(one_container_id "$s3" "$svc2") || { fail "step 5: svc2 on s3 running after rollback" "expected 1 running container"; s5_c2_s3_after=""; }
[ -n "$s5_c2_s3_after" ] || fail "step 5: svc2 on s3 running after rollback" "empty container ID"
expect_eq "step 5: svc2 on s3 still runs recorded ID" "$s5_c2_s3" "$s5_c2_s3_after"

for s in "$svc1" "$svc2"; do
  spec=$(complete_listing inside "$s1" docker service inspect --format '{{json .Spec}}' "$s") || die "cannot inspect $s spec after step 5"
  expect_contains "step 5: $s spec holds v1 digest" "$spec" "$WEB_V1_DIGEST"
  expect_not_contains "step 5: $s spec does not hold v2 digest" "$spec" "$WEB_V2_DIGEST"
  for srv in "$s2" "$s3"; do
    cid=$(one_healthy_container_id "$srv" "$s") || { fail "step 5: one healthy container for $s on $srv after rollback" "missing or unhealthy"; continue; }
    pass "step 5: one healthy container for $s on $srv after rollback ($cid)"
  done
done
s5_id1_after=$(service_id "$svc1") || die "cannot read svc1 ID after step 5"
[ -n "$s5_id1_after" ] || die "empty svc1 ID after step 5"
s5_id2_after=$(service_id "$svc2") || die "cannot read svc2 ID after step 5"
[ -n "$s5_id2_after" ] || die "empty svc2 ID after step 5"
s5_ver2_after=$(service_version "$svc2") || die "cannot read svc2 version after step 5"
[ -n "$s5_ver2_after" ] || die "empty svc2 version after step 5"
expect_eq "step 5: svc1 ID unchanged" "$s5_id1_before" "$s5_id1_after"
expect_eq "step 5: svc2 ID unchanged" "$s5_id2_before" "$s5_id2_after"
expect_eq "step 5: svc2 version unchanged when unit 1 failed" "$s5_ver2_before" "$s5_ver2_after"

# Step 6: kedgr scale web --replicas 3 is refused with the new text and leaves both service versions unchanged.
s6_ver1_before=$(service_version "$svc1") || die "cannot read svc1 version before step 6"
[ -n "$s6_ver1_before" ] || die "empty svc1 version before step 6"
s6_ver2_before=$(service_version "$svc2") || die "cannot read svc2 version before step 6"
[ -n "$s6_ver2_before" ] || die "empty svc2 version before step 6"

out=$(cli scale web --replicas 3 </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s6-scale.out"
expect_code "step 6: scale on per_server role is refused" 1 "$code" "$out"
expect_contains "step 6: scale refusal carries new text" "$out" \
  "the role runs on every matching server; set placement.per_server in the manifest to change how many run on each server"

s6_ver1_after=$(service_version "$svc1") || die "cannot read svc1 version after step 6"
[ -n "$s6_ver1_after" ] || die "empty svc1 version after step 6"
s6_ver2_after=$(service_version "$svc2") || die "cannot read svc2 version after step 6"
[ -n "$s6_ver2_after" ] || die "empty svc2 version after step 6"
expect_eq "step 6: svc1 version unchanged after refused scale" "$s6_ver1_before" "$s6_ver1_after"
expect_eq "step 6: svc2 version unchanged after refused scale" "$s6_ver2_before" "$s6_ver2_after"

# Step 7: throwaway container on s2 on the environment network checks http://web-web/ and tasks.web-web addresses.
expected_ips_raw=""
for srv in "$s2" "$s3"; do
  for s in "$svc1" "$svc2"; do
    cid=$(one_container_id "$srv" "$s") || die "step 7: cannot find running container for $s on $srv"
    [ -n "$cid" ] || die "step 7: empty container ID for $s on $srv"
    ip=$(complete_listing inside "$srv" docker inspect --format "{{with index .NetworkSettings.Networks \"$NETWORK\"}}{{.IPAddress}}{{end}}" "$cid") ||
      die "step 7: cannot inspect overlay IP for $cid ($s on $srv)"
    [ -n "$ip" ] || die "step 7: empty overlay IP for $cid ($s on $srv) on network $NETWORK"
    expected_ips_raw="${expected_ips_raw}${ip}"$'\n'
  done
done
expected_ips=$(printf '%s' "$expected_ips_raw" | awk 'NF' | sort -u)
expect_eq "step 7: inspected four distinct task addresses on $NETWORK" 4 "$(printf '%s\n' "$expected_ips" | wc -l)"

probe_ctr="$PROJECT-$ENVN-dns-$nonce"
existing_probe=$(complete_listing inside "$s2" docker ps -aq --no-trunc --filter "name=^/${probe_ctr}\$") || die "step 7: cannot list containers on s2"
[ -z "$existing_probe" ] || die "step 7: throwaway container $probe_ctr already exists on s2"

probe_cid=$(inside "$s2" docker create --name "$probe_ctr" --network "$NETWORK" \
  --entrypoint sh "$REG/e2e/web@$WEB_V1_DIGEST" -c \
  'wget -q -O /dev/null http://web-web/ && printf "WGET_OK\n" && getent ahostsv4 tasks.web-web' </dev/null) ||
  die "step 7: cannot create throwaway container $probe_ctr on s2"
[ -n "$probe_cid" ] || die "step 7: empty container ID for $probe_ctr on s2"
owned_containers["$s2|$probe_cid"]=1
probe_out=$(inside "$s2" docker start -a "$probe_cid" </dev/null 2>&1); probe_code=$?
remove_owned_container "$s2" "$probe_cid"
printf '%s\n' "$probe_out" >"$LOG/per-server-s7-probe.out"

expect_code "step 7: throwaway wget and tasks.web-web lookup exit 0" 0 "$probe_code" "$probe_out"
expect_eq "step 7: wget http://web-web/ succeeded" "WGET_OK" "$(printf '%s\n' "$probe_out" | sed -n '1p')"
resolved_ips=$(printf '%s\n' "$probe_out" | awk 'NR > 1 && NF { print $1 }' | sort -u)
expect_eq "step 7: tasks.web-web resolves to the exact four task addresses" "$expected_ips" "$resolved_ips"

# Step 8: remove web and prove complete listing shows no service named $svc1*.
out=$(cli remove web </dev/null 2>&1); code=$?
printf '%s\n' "$out" >"$LOG/per-server-s8-remove.out"
expect_code "step 8: remove web succeeds" 0 "$code" "$out"

svcs_s8=$(list_web_services) || die "cannot list web services after step 8"
expect_eq "step 8: no service named $svc1* remains" "" "$svcs_s8"

finish
