#!/bin/bash
# Real SSH setup, running image identity, retained incidents and both alert transports.
set -uo pipefail
scenario_started=$SECONDS
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
export E2E_ROOT
export FS_HOME="$RUN/trivy-home"
export HOME="$FS_HOME"
bash "$REPO/test/e2e/trivyfixture/self-checks.sh" || { fail "Trivy fixture self-checks" "self-check failed"; finish; }
TWO_SERVERS_NAME=trivy
. "$REPO/test/e2e/two-servers.sh"
export HOME="$FS_HOME"
. "$REPO/test/e2e/trivy.sh"
TRIVY_LABEL=116-trivy
trivy_begin || die "cannot prepare Trivy fixture"
TRIVY_STARTED=$scenario_started

check_names_absent() {
  local rows
  rows=$(trivy_checks) || return 1
  jq -e 'all(.[]; (.name | startswith("vulnerabilities:")) | not)' <<<"$rows" >/dev/null || return 1
  rows=$(trivy_cluster_checks) || return 1
  jq -e 'all(.[]; (.name | startswith("trivy:")) | not)' <<<"$rows" >/dev/null
}
deliveries_are() {
  local name=$1 state=$2 want=$3 transport count
  for transport in webhook telegram; do
    count=$(trivy_delivery_count "$transport" "$name" "$state") || return 1
    [ "$count" = "$want" ] || return 1
  done
}
assert_deliveries() {
  local state=$1 want=$2 name
  for name in web/main twin/main side/svc; do
    wait_trivy_state "$want $state deliveries for $name" deliveries_are "vulnerabilities:$name" "$state" "$want" || die "unexpected deliveries for $name"
  done
}
check_all() {
  local state=$1 detail=$2 name
  for name in web/main twin/main side/svc; do
    wait_trivy_state "$name $state $detail" trivy_check_is "vulnerabilities:$name" "$state" "$detail" || die "wrong $name check"
  done
}
service_id() {
  local id
  id=$(inside "$server_a" docker service inspect "$PROJECT-$ENVN-web-main" --format '{{.ID}}') || return 1
  [[ "$id" =~ ^[a-z0-9]+$ ]] || return 1
  printf '%s\n' "$id"
}
web_current_assessment() {
  local rows
  rows=$(trivy_checks) || return 1
  jq -e '.[] | select(.name == "vulnerabilities:web/main" and .state == "critical") | .detail | contains("CVE-2090-10003") and (contains("previous image") | not)' <<<"$rows" >/dev/null
}
web_image() {
  local ids image
  ids=$(complete_listing inside "$server_a" docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$PROJECT-$ENVN-web-main") || return 1
  [[ "$ids" =~ ^[a-f0-9]{64}$ ]] || return 1
  image=$(inside "$server_a" docker inspect --format '{{.Image}}' "$ids") || return 1
  [[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]] || return 1
  printf '%s\n' "$image"
}
collect_again() {
  local now at next
  now=$(curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/now") || return 1
  next=$(date -u -d "$now + 1 minute" +%Y-%m-%dT%H:%M:%SZ) || return 1
  wait_trivy_state 'collector clock acknowledgement' trivy_clock_waiting "$server_a" "$next" || return 1
  at=$(date -u -d "$now + 2 minutes" +%Y-%m-%dT%H:%M:%SZ) || return 1
  advance_trivy_slot "$at"
}
scan() {
  local mode=$1 findings=${2:-'[]'}
  set_trivy_result "$server_a" "$mode" "$findings" || die "cannot set scanner result"
  advance_trivy_slot || die "cannot advance daily slot"
  wait_trivy_report "$server_a" succeeded "$TRIVY_SLOT" || die "daily scan did not finish"
}
restart_scanner_agent() {
  inside "$server_a" systemctl restart kedgr.service || return 1
  wait_trivy_state 'restarted agent API' trivy_cli checks --json
}

# 1. Off is visible and produces neither downloads nor workers/checks.
trivy_setup off || die "setup without Trivy failed"
jq -e '.steps | any(.step == "trivy" and .detail == "scans are off")' "$LOG/trivy-setup-off.json" >/dev/null || die "setup omitted the visible off step"
check_names_absent || die "disabled setup created Trivy checks"
listing=$(complete_listing inside "$server_a" find /var/lib/kedgr -maxdepth 1 -mindepth 1 -printf '%f\n') || die "cannot list agent state"
if grep -Fxq trivy <<<"$listing"; then die "disabled setup created scanner storage"; fi
clock=$(trivy_clock_state) || die "cannot inspect fixture traffic"
jq -e '.downloads == 0 and (.reads | length == 0)' <<<"$clock" >/dev/null || die "disabled setup accessed scanner fixtures"
pass "step 1: setup reports off with no scanner downloads, clock access, storage or checks"

# 2. The fixture changes only compiled pins and time. Setup still downloads and verifies.
install_trivy_fixture "$server_a" || die "cannot install fixture inputs"
set_trivy_result "$server_a" clean || die "cannot set initial result"
setup_before=$(inside "$server_a" date -u +%s) || die "cannot read setup clock before probe"
trivy_setup enabled --enable-trivy || die "cannot enable default schedule"
setup_after=$(inside "$server_a" date -u +%s) || die "cannot read setup clock after probe"
installed=$(inside "$server_a" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash installed scanner"
[ "${installed%% *}" = "$TRIVY_BINARY_SHA" ] || die "wrong installed binary"
config=$(inside "$server_a" cat /etc/kedgr/agent.json) || die "cannot read saved settings"
jq -e '.cluster.trivy.hour == 2' <<<"$config" >/dev/null || die "default hour is not 2"
zone=$(inside "$server_a" date +%Z) || die "cannot read actual zone"
[ "$zone" = UTC ] || die "this controlled-clock fixture requires UTC servers"
jq -e --arg zone "$zone" '.steps | any(.step == "trivy" and (.detail | contains($zone)) and (.detail | contains("next")))' "$LOG/trivy-setup-enabled.json" >/dev/null || die "setup omitted zone or next run"
schedule=$(jq -er '.steps[] | select(.step == "trivy") | .detail' "$LOG/trivy-setup-enabled.json") || die "cannot read setup schedule"
python3 - "$setup_before" "$setup_after" "$schedule" <<'PY' || die "setup next run does not match the server clock"
from datetime import datetime, timedelta, timezone
import sys
candidates = []
for value in sys.argv[1:3]:
    now = datetime.fromtimestamp(int(value), timezone.utc)
    at = now.replace(hour=2, minute=0, second=0, microsecond=0)
    if at <= now:
        at += timedelta(days=1)
    candidates.append(at.strftime("next %Y-%m-%d %H:%M %z %Z"))
assert any(candidate in sys.argv[3] for candidate in candidates), sys.argv[3]
PY
wait_trivy_state 'pending coverage before first scan' trivy_cluster_is unknown pending || die "no pending coverage"
downloads=$(trivy_clock_state | jq -er .downloads) || die "cannot count downloads"
trivy_setup preserved || die "unflagged setup failed"
again=$(inside "$server_a" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash preserved scanner"
[ "$again" = "$installed" ] || die "setup replaced matching installation"
config=$(inside "$server_a" cat /etc/kedgr/agent.json) || die "cannot read preserved settings"
jq -e '.cluster.trivy.hour == 2' <<<"$config" >/dev/null || die "unflagged setup dropped settings"
[ "$(trivy_clock_state | jq -er .downloads)" = "$downloads" ] || die "unflagged setup downloaded again"
pass "step 2: default hour 2, actual UTC zone and next run, verified installation and preserved settings"

# Repair matching bytes through real setup, then prove convergence without a fetch.
metadata=$(inside "$server_a" stat -c '%u:%g %a' /usr/local/lib/kedgr /usr/local/lib/kedgr/trivy) || die "cannot capture scanner metadata"
[ "$metadata" = $'0:0 755\n0:0 755' ] || die "initial scanner metadata is unexpected"
inside "$server_a" systemctl stop kedgr.service || die "cannot stop agent before metadata fixture"
inside "$server_a" chown 1000:1000 /usr/local/lib/kedgr || die "cannot change scanner directory owner"
inside "$server_a" chmod 2777 /usr/local/lib/kedgr || die "cannot change scanner directory mode"
inside "$server_a" chmod 0644 /usr/local/lib/kedgr/trivy || die "cannot restrict scanner executable"
trivy_setup metadata-repaired || die "unflagged scanner metadata repair failed"
repaired=$(inside "$server_a" stat -c '%u:%g %a' /usr/local/lib/kedgr /usr/local/lib/kedgr/trivy) || die "cannot inspect repaired scanner metadata"
[ "$repaired" = "$metadata" ] || die "agent scanner metadata was not repaired"
again=$(inside "$server_a" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash repaired scanner"
[ "$again" = "$installed" ] || die "metadata repair changed scanner bytes"
current_downloads=$(trivy_clock_state | jq -er .downloads) || die "cannot count repair downloads"
[[ "$current_downloads" =~ ^[0-9]+$ ]] && [ "$current_downloads" = "$downloads" ] || die "metadata repair downloaded a scanner"
jq -e '.steps | any(.step == "trivy" and .status == "changed" and (.detail | contains("permissions")))' "$LOG/trivy-setup-metadata-repaired.json" >/dev/null || die "repair did not report changed permissions"
trivy_setup metadata-current || die "setup after metadata repair failed"
jq -e '.steps | any(.step == "trivy" and .status == "ok")' "$LOG/trivy-setup-metadata-current.json" >/dev/null || die "scanner metadata repair did not converge"
again=$(inside "$server_a" sha256sum /usr/local/lib/kedgr/trivy) || die "cannot hash current scanner"
current_metadata=$(inside "$server_a" stat -c '%u:%g %a' /usr/local/lib/kedgr /usr/local/lib/kedgr/trivy) || die "cannot inspect current scanner metadata"
current_downloads=$(trivy_clock_state | jq -er .downloads) || die "cannot count current downloads"
[ "$again" = "$installed" ] && [ "$current_metadata" = "$metadata" ] && [ "$current_downloads" = "$downloads" ] || die "current scanner setup changed installation or downloads"
pass "scanner metadata repair restores root:0755 without downloads and converges"

# The target is the same owned installation; refuse the link without changing it.
link_target="/usr/local/lib/kedgr-$PROJECT-$ENVN-link-target"
inside "$server_a" systemctl stop kedgr.service || die "cannot stop agent before symlink fixture"
inside "$server_a" sh -c '[ ! -e "$1" ] && [ ! -L "$1" ] && mv /usr/local/lib/kedgr "$1" && ln -s "$1" /usr/local/lib/kedgr' sh "$link_target" || die "cannot prepare owned symlink fixture"
linked_before=$(inside "$server_a" find "$link_target" -printf '%P %y %U:%G %m\n') || die "cannot capture link target metadata"
[ -n "$linked_before" ] || die "empty link target metadata"
rc=0
trivy_setup linked-directory || rc=$?
[ "$rc" = 1 ] || die "setup accepted a symlinked scanner directory"
jq -e '.ok == false and any(.steps[]; .status == "failed" and .detail == "trivy install directory is not a regular directory")' "$LOG/trivy-setup-linked-directory.json" >/dev/null || die "symlink refusal omitted the fixed diagnostic"
linked_after=$(inside "$server_a" find "$link_target" -printf '%P %y %U:%G %m\n') || die "cannot inspect refused link target"
linked_hash=$(inside "$server_a" sha256sum "$link_target/trivy") || die "cannot hash refused link target"
current_downloads=$(trivy_clock_state | jq -er .downloads) || die "cannot count symlink refusal downloads"
[ "$linked_after" = "$linked_before" ] && [ "${linked_hash%% *}" = "$TRIVY_BINARY_SHA" ] && [ "$current_downloads" = "$downloads" ] || die "symlink refusal changed its target or downloads"
link=$(inside "$server_a" readlink /usr/local/lib/kedgr) || die "cannot inspect refused installation link"
[ "$link" = "$link_target" ] || die "setup replaced the refused link"
inside "$server_a" sh -c '[ -L /usr/local/lib/kedgr ] && rm /usr/local/lib/kedgr && mv "$1" /usr/local/lib/kedgr' sh "$link_target" || die "cannot restore owned scanner directory"
inside "$server_a" systemctl start kedgr.service || die "cannot restart restored scanner agent"
wait_trivy_state 'restored scanner agent API' trivy_cli checks --json || die "restored agent unavailable"
pass "symlinked scanner directory is refused with its target unchanged"

# Use the existing loopback receivers through owned SSH forwards.
ssh -S "$private/$server_a.ssh" -O forward -R "$TG_LISTEN:$TG_LISTEN" -R "$HOOK_LISTEN:$HOOK_LISTEN" "$server_a" || die "cannot forward notification receivers"
inside "$server_a" systemctl stop kedgr.service || die "cannot stop agent for receiver configuration"
jq --arg tg "http://$TG_LISTEN" '.telegram_api_url=$tg' <<<"$config" |
  inside "$server_a" sh -c 'cat > /etc/kedgr/agent.json; chown kedgr:kedgr /etc/kedgr/agent.json; chmod 0600 /etc/kedgr/agent.json' || die "cannot configure Telegram receiver"
inside "$server_a" systemctl start kedgr.service || die "cannot start configured agent"
wait_trivy_state 'configured agent API' trivy_cli checks --json || die "agent unavailable"
trivy_cli secret set TELEGRAM_BOT_TOKEN <"$RUN/tg-token" >/dev/null || die "cannot set Telegram secret"
printf '%s' "http://$HOOK_LISTEN/trivy/$PROJECT/$ENVN" | trivy_cli secret set ALERT_WEBHOOK_URL >/dev/null || die "cannot set webhook secret"

# 3. Three managed owners share an immutable image. The unrelated image differs.
trivy_deploy web "$WEB_V1_DIGEST" || die "web deployment failed"
trivy_deploy twin "$WEB_V1_DIGEST" || die "twin deployment failed"
trivy_deploy side || die "Compose deployment failed"
image_a=$(web_image) || die "cannot capture exactly one running web image"
twins=$(complete_listing inside "$server_a" docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$PROJECT-$ENVN-twin-main") || die "cannot list twin container"
[[ "$twins" =~ ^[a-f0-9]{64}$ ]] || die "expected one twin container"
twin_image=$(inside "$server_a" docker inspect --format '{{.Image}}' "$twins") || die "cannot inspect twin image"
[ "$twin_image" = "$image_a" ] || die "twin does not share web image"
managed=$(complete_listing inside "$server_a" docker ps -q --no-trunc --filter "label=com.docker.compose.project=$PROJECT-$ENVN-side") || die "cannot list Compose containers"
[[ "$managed" =~ ^[a-f0-9]{64}$ ]] || die "expected one Compose container"
side_image=$(inside "$server_a" docker inspect --format '{{.Image}}' "$managed") || die "cannot inspect Compose image"
[ "$side_image" = "$image_a" ] || die "Compose does not share web image"
inside "$server_a" docker pull "$REG/e2e/web@$WEB_V2_DIGEST" >"$LOG/trivy-unrelated-pull.log" 2>&1 || die "cannot load local unrelated image"
image_b=$(inside "$server_a" docker image inspect "$REG/e2e/web@$WEB_V2_DIGEST" --format '{{.Id}}') || die "cannot inspect replacement image"
[[ "$image_b" =~ ^sha256:[a-f0-9]{64}$ ]] && [ "$image_b" != "$image_a" ] || die "replacement image identity is invalid"
unrelated="$PROJECT-$ENVN-unrelated"
listing=$(complete_listing inside "$server_a" docker ps -a --format '{{.Names}}') || die "cannot check unrelated name"
if grep -Fxq "$unrelated" <<<"$listing"; then die "unrelated fixture name already exists"; fi
inside "$server_a" docker run -d --name "$unrelated" "$image_b" >/dev/null || die "cannot run unrelated fixture"
pass "step 3: Swarm owners and Compose share $image_a; unrelated fixture uses $image_b"

# 4. One image scan and one DB refresh, both at the required effective priorities.
scan clean
generation=$TRIVY_GENERATION
check_all ok '0 critical'
wait_trivy_state 'clean server coverage' trivy_cluster_is ok 'coverage complete' || die "clean scan has incomplete coverage"
records=$(trivy_invocations "$server_a") || die "cannot read scanner invocations"
jq -e --argjson generation "$generation" --arg id "$image_a" '[.[] | select(.generation == $generation)] | length == 2 and all(.nice == 19 and .io_class == 3) and ([.[] | select(.image_id != "") | .image_id] == [$id])' <<<"$records" >/dev/null || die "scan was duplicated, included unrelated image, or missed priorities"
pass "step 4: one managed ID, one DB refresh, nice 19 and idle I/O, clean checks"

# 5-6. Advisory changes on the unchanged ID reuse transitions; reminders are disabled.
inside "$server_a" docker tag "$image_b" "$REG/e2e/web:v1" || die "cannot move local source tag"
[ "$(web_image)" = "$image_a" ] || die "moving the tag replaced a running image"
high='[{"advisory":"CVE-2090-10001","package":"musl","installed":"1.0","fixed":"1.1","severity":"HIGH"}]'
changed='[{"advisory":"CVE-2090-10002","package":"musl","installed":"1.0","fixed":"1.2","severity":"HIGH"}]'
critical='[{"advisory":"CVE-2090-10003","package":"openssl","installed":"1.0","fixed":"2.0","severity":"CRITICAL"}]'
critical=$(jq -cn --argjson high "$changed" --argjson critical "$critical" '$high + $critical') || die "cannot combine high and critical findings"
scan vulnerable "$high"
check_all warning CVE-2090-10001
assert_deliveries warning 1
records=$(trivy_invocations "$server_a") || die "cannot read immutable-ID evidence"
jq -e --argjson generation "$TRIVY_GENERATION" --arg id "$image_a" '[.[] | select(.generation == $generation and .image_id != "") | .image_id] == [$id]' <<<"$records" >/dev/null || die "moving a tag changed the scanned ID"
pass "step 5: new CVE on unchanged old ID alerts each affected workload once on both transports"
scan vulnerable "$high"
check_all warning CVE-2090-10001
assert_deliveries warning 1
scan vulnerable "$changed"
check_all warning CVE-2090-10002
assert_deliveries warning 1
scan vulnerable "$critical"
check_all critical CVE-2090-10003
assert_deliveries critical 1
assert_deliveries warning 1
pass "step 6: repeated and same-severity results update details without reminders; critical transitions alert once"

# 7. Invalid and interrupted assessments keep persisted findings and never recover.
set_trivy_result "$server_a" malformed || die "cannot set invalid result"
advance_trivy_slot || die "cannot advance invalid report slot"
wait_trivy_report "$server_a" failed "$TRIVY_SLOT" || die "invalid report did not fail"
check_all critical CVE-2090-10003
assert_deliveries ok 0
curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/block" >/dev/null || die "cannot arm interrupted scan"
set_trivy_result "$server_a" blocked || die "cannot block interrupted scan"
advance_trivy_slot || die "cannot start interrupted scan"
wait_trivy_state 'interrupted scan acknowledgement' trivy_block_entered || die "scan never entered gate"
inside "$server_a" systemctl stop kedgr.service || die "cannot interrupt scanner"
curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/release" >/dev/null || die "cannot release interrupted fixture"
restart_scanner_agent || die "cannot restart after interruption"
check_all critical CVE-2090-10003
assert_deliveries ok 0
pass "step 7: invalid report and interrupted scan survive restart with findings and no recovery"

# 8. A held scan must not block deployment or assign A's results to replacement B.
curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/block" >/dev/null || die "cannot arm replacement gate"
set_trivy_result "$server_a" blocked "$critical" || die "cannot set held findings"
advance_trivy_slot || die "cannot start held scan"
wait_trivy_state 'held scan acknowledgement' trivy_block_entered || die "scan never entered replacement gate"
before_id=$(service_id) || die "cannot capture service ID before replacement"
trivy_deploy web "$WEB_V2_DIGEST" || die "deployment blocked behind scanner"
[ "$(web_image)" = "$image_b" ] || die "replacement is not running B"
curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/release" >/dev/null || die "cannot release held scan"
wait_trivy_report "$server_a" succeeded "$TRIVY_SLOT" || die "held scan did not finish"
wait_trivy_state 'replacement pending after held scan' trivy_check_is vulnerabilities:web/main critical 'replacement' || die "old findings transferred to replacement"
report=$(trivy_report "$server_a") || die "cannot inspect held scan report"
jq -e 'all(.images[].owners[]; .app != "web")' <<<"$report" >/dev/null || die "held report retained departed web ownership"
assert_deliveries ok 0
pass "step 8: deploy completes while scanner is held; replacement B stays pending with retained incident"

# 9. Independently replace A after its successful report, without changing service identity.
trivy_deploy web "$WEB_V1_DIGEST" || die "cannot restore A for post-report replacement"
[ "$(web_image)" = "$image_a" ] || die "restored web is not A"
scan vulnerable "$critical"
wait_trivy_state 'committed current A findings' web_current_assessment || die "no committed current A assessment"
service_before=$(service_id) || die "cannot capture committed service ID"
trivy_deploy web "$WEB_V2_DIGEST" || die "cannot replace committed A"
service_after=$(service_id) || die "cannot capture updated service ID"
[ "$service_before" = "$service_after" ] && [ "$service_after" = "$before_id" ] || die "in-place update changed service ID"
[ "$(web_image)" = "$image_b" ] || die "post-report replacement is not B"
collect_again || die "cannot request next scheduled collection"
wait_trivy_state 'post-report previous-image detail' trivy_check_is vulnerabilities:web/main critical 'previous image' || die "replacement inherited current A findings"
checks=$(trivy_checks) || die "cannot read replacement check"
jq -e --arg a "${image_a:7:12}" --arg b "${image_b:7:12}" '.[] | select(.name == "vulnerabilities:web/main") | (.detail | contains($a) and contains($b) and contains("awaiting scan"))' <<<"$checks" >/dev/null || die "check omitted previous/pending identities"
assert_deliveries ok 0
pass "step 9: unchanged service ID, changed running image; fresh collection shows previous incident and pending B"

# 10. Only a complete clean B assessment recovers. Inspect one complete TUI frame.
scan clean
check_all ok '0 critical'
assert_deliveries ok 1
assert_deliveries critical 1
tui="$LOG/trivy-tui"
mkdir -p "$tui" || die "cannot create TUI output directory"
cat >"$tui/script.json" <<'JSON'
[
  {"wait_text":"Apps ·","timeout":"60s"},
  {"keys":["/"]},
  {"type":"web"},
  {"keys":["enter"]},
  {"keys":["enter"]},
  {"wait_text":"Checks","timeout":"60s"},
  {"wait_text":"vulnerabilities:web/main ok","timeout":"60s"},
  {"wait_text":"0 critical","timeout":"60s"},
  {"snapshot":"clean"},
  {"keys":["esc","q"]},
  {"expect_exit":0}
]
JSON
ps_json=$(trivy_cli ps --all --json) || die "cannot size TUI from running inventory"
rows=$(jq -er '[.[].roles[].replicas[]] | length' <<<"$ps_json") || die "cannot count TUI rows"
rows=$((rows+60))
[ "$rows" -ge 60 ] || rows=60
[ "$rows" -le 900 ] || rows=900
"$TUI_BIN" --command "\"$TRIVY_KEDGR\" ui -e \"$ENVN\" --project \"$PROJECT\" --config \"$TRIVY_CONFIG\"" \
  --size "220x$rows" --script "$tui/script.json" --out "$tui/out" --timeout 180s \
  >"$tui/driver.out" 2>&1 || die "TUI did not show complete clean check frame"
snapshot=$(cat "$tui/out/clean.txt") || die "cannot read TUI snapshot"
count=$(grep -Fc 'vulnerabilities:web/main ok' <<<"$snapshot") || die "clean check absent from TUI"
[ "$count" = 1 ] || die "TUI clean check was duplicated"
pass "step 10: complete clean assessment recovers once per incident on both transports; one TUI snapshot shows web check"

# Adopt a real service whose task supplies only the matching environment label.
# Keep image A on independent bound workloads so exclusion of B has a positive control.
trivy_deploy web "$WEB_V1_DIGEST" || die "cannot restore the independent control image"
control_image=$(web_image) || die "cannot capture the independent control image"
[ "$control_image" = "$image_a" ] || die "independent control is not image A"
adopted_service="$PROJECT-$ENVN-adopted-main"
listing=$(complete_listing inside "$server_a" docker service ls --format '{{.Name}}') || die "cannot check adopted service name"
if grep -Fxq "$adopted_service" <<<"$listing"; then die "adopted fixture service name already exists"; fi
control_spec=$(inside "$server_a" docker service inspect "$PROJECT-$ENVN-web-main") || die "cannot inspect control service network"
control_network=$(jq -er '.[0].Spec.TaskTemplate.Networks | if length == 1 then .[0].Target else empty end' <<<"$control_spec") || die "control service must have exactly one network"
[ -n "$control_network" ] || die "empty control network"
inside "$server_a" docker service create --detach --name "$adopted_service" --network "$control_network" \
  --label "kedgr.e2e.trivy=$PROJECT/$ENVN" --container-label "kedgr.environment=$ENVN" \
  --health-cmd true --health-interval 2s --health-timeout 2s --health-start-period 1s --health-retries 3 \
  "$REG/e2e/web@$WEB_V2_DIGEST" >"$LOG/trivy-adopted-create.out" 2>&1 || die "cannot create owned adopted service"
adopted_id=$(inside "$server_a" docker service inspect "$adopted_service" --format '{{.ID}}') || die "cannot capture adopted service ID"
[[ "$adopted_id" =~ ^[a-z0-9]{25}$ ]] || die "invalid adopted service ID"
adopted_node=$(inside "$server_a" docker info --format '{{.Swarm.NodeID}}') || die "cannot capture adopted task node"
[[ "$adopted_node" =~ ^[a-z0-9]{25}$ ]] || die "invalid adopted node ID"
adopted_task_is() {
  local environment=$1 phase=$2 ids container task_id task service
  ids=$(complete_listing inside "$server_a" docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$adopted_service") || return 1
  [[ "$ids" =~ ^[a-f0-9]{64}$ ]] || return 1
  container=$(inside "$server_a" docker inspect "$ids") || return 1
  # The container inherits kedgr.test.version from the fixture image.
  jq -e --arg id "$ids" --arg image "$image_b" --arg service "$adopted_service" --arg sid "$adopted_id" --arg env "$environment" '
    length == 1 and all(.Id == $id and .Image == $image and .State.Running and .State.Health.Status == "healthy"
      and .Config.Labels["com.docker.swarm.service.id"] == $sid
      and .Config.Labels["com.docker.swarm.service.name"] == $service
      and ((.Config.Labels | with_entries(select((.key | startswith("kedgr.")) and .key != "kedgr.test.version"))) == {"kedgr.environment":$env}))' <<<"$container" >/dev/null || return 1
  task_id=$(jq -er '.[0].Config.Labels["com.docker.swarm.task.id"]' <<<"$container") || return 1
  [[ "$task_id" =~ ^[a-z0-9]{25}$ ]] || return 1
  task=$(inside "$server_a" docker inspect --type task "$task_id") || return 1
  jq -e --arg task "$task_id" --arg sid "$adopted_id" --arg node "$adopted_node" --arg container "$ids" --arg env "$environment" '
    length == 1 and all(.ID == $task and .ServiceID == $sid and .NodeID == $node
      and .DesiredState == "running" and .Status.State == "running" and .Status.ContainerStatus.ContainerID == $container
      and .Spec.ContainerSpec.Labels == {"kedgr.environment":$env})' <<<"$task" >/dev/null || return 1
  service=$(inside "$server_a" docker service inspect "$adopted_service") || return 1
  jq -e --arg id "$adopted_id" --arg env "$environment" --arg scope "$PROJECT/$ENVN" '
    length == 1 and all(.ID == $id and .Spec.Labels["kedgr.e2e.trivy"] == $scope
      and .Spec.TaskTemplate.ContainerSpec.Labels == {"kedgr.environment":$env})' <<<"$service" >/dev/null || return 1
  printf '%s\n' "$container" >"$LOG/trivy-adopted-$phase-container.json" || return 1
  printf '%s\n' "$task" >"$LOG/trivy-adopted-$phase-task.json" || return 1
  printf '%s\n' "$service" >"$LOG/trivy-adopted-$phase-service.json"
}
wait_trivy_state 'healthy adopted task with only matching environment' adopted_task_is "$ENVN" before || die "adopted task identity or labels are wrong"
cat >>"$TRIVY_MANIFEST/kedgr.yml" <<YML
  adopted:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        service: $adopted_service
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
trivy_cli deploy adopted --adopt --version "$WEB_V2_DIGEST" --manifest-dir "$TRIVY_MANIFEST" \
  >"$LOG/trivy-adopted-deploy.out" 2>&1 || die "cannot adopt matching partial-label service"
grep -Fq 'state: succeeded' "$LOG/trivy-adopted-deploy.out" || die "adoption did not reach its terminal success"
wait_trivy_state 'adopted identity and partial labels preserved' adopted_task_is "$ENVN" matching || die "adoption changed task identity or labels"
for id in "$image_a" "$image_b"; do
  advisory=CVE-2090-11601
  [ "$id" = "$image_b" ] || advisory=CVE-2090-11602
  jq -cn --arg advisory "$advisory" '{mode:"vulnerable",findings:[{advisory:$advisory,package:"openssl",installed:"1.0",fixed:"2.0",severity:"CRITICAL"}]}' |
    inside "$server_a" sh -c 'cat > "$1" && chown kedgr:kedgr "$1"' sh "/var/lib/kedgr-faketrivy/image-${id#sha256:}.json" || die "cannot seed independent adopted and control findings"
done
collect_again || die "cannot collect adopted ownership"
wait_trivy_state 'collected adopted binding before its scan' trivy_check_is vulnerabilities:adopted/main unknown || die "adopted binding was not collected before scanning"
set_trivy_result "$server_a" clean || die "cannot start matching-label generation"
advance_trivy_slot || die "cannot advance matching-label scan"
wait_trivy_report "$server_a" succeeded "$TRIVY_SLOT" || die "matching-label scan did not succeed"
report=$(trivy_report "$server_a") || die "cannot read matching-label report"
jq -e --arg id "$image_a" '.images | any(.id == $id and any(.owners[]; .app == "web" and .role == "main") and any(.findings[]; .advisory == "CVE-2090-11602"))' <<<"$report" >/dev/null || die "independent control was not scanned"
wait_trivy_state 'independent control finding' trivy_check_is vulnerabilities:web/main critical CVE-2090-11602 || die "independent control finding did not appear"
printf '%s\n' "$report" >"$LOG/trivy-adopted-matching-report.json" || die "cannot save matching-label evidence"
pass "adopted service and task identities verified; independent control advisory scanned"
jq -e --arg id "$image_b" '.images | any(.id == $id and any(.owners[]; .app == "adopted" and .role == "main") and any(.findings[]; .advisory == "CVE-2090-11601"))' <<<"$report" >/dev/null || die "matching environment-only adopted task was omitted despite a scanned control"
wait_trivy_state 'adopted advisory counted' trivy_check_is vulnerabilities:adopted/main critical '1 critical' || die "adopted finding was not counted"
wait_trivy_state 'adopted advisory detail' trivy_check_is vulnerabilities:adopted/main critical CVE-2090-11601 || die "adopted advisory did not appear"
records=$(trivy_invocations "$server_a") || die "cannot read matching-label invocations"
jq -e --argjson generation "$TRIVY_GENERATION" --arg a "$image_a" --arg b "$image_b" '[.[] | select(.generation == $generation and .image_id != "") | .image_id] | sort == ([$a,$b] | sort)' <<<"$records" >/dev/null || die "matching-label scan did not include exactly the control and adopted IDs"
old_adopted=$(jq -er '.[0].Id' "$LOG/trivy-adopted-matching-container.json") || die "cannot capture old adopted container"
[[ "$old_adopted" =~ ^[a-f0-9]{64}$ ]] || die "invalid old adopted container"
inside "$server_a" docker service update --detach --container-label-add "kedgr.environment=${ENVN}conflict" "$adopted_id" \
  >"$LOG/trivy-adopted-conflict-update.out" 2>&1 || die "cannot set conflicting task label"
wait_trivy_state 'replacement adopted task with conflicting environment' adopted_task_is "${ENVN}conflict" conflicting || die "conflicting replacement task did not become healthy"
listing=$(complete_listing inside "$server_a" docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$adopted_service") || die "cannot prove old adopted container stopped"
if grep -Fxq "$old_adopted" <<<"$listing"; then die "old matching adopted container is still running"; fi
collect_again || die "cannot collect conflicting-label ownership"
set_trivy_result "$server_a" clean || die "cannot start conflicting-label generation"
advance_trivy_slot || die "cannot advance conflicting-label scan"
wait_trivy_report "$server_a" succeeded "$TRIVY_SLOT" || die "conflicting-label scan did not succeed"
report=$(trivy_report "$server_a") || die "cannot read conflicting-label report"
jq -e --arg a "$image_a" --arg b "$image_b" '(.images | all(.id != $b)) and (.images | any(.id == $a and any(.owners[]; .app == "web" and .role == "main") and any(.findings[]; .advisory == "CVE-2090-11602")))' <<<"$report" >/dev/null || die "conflicting task was included or independent control was omitted"
wait_trivy_state 'control still scanned with conflicting adopted task' trivy_check_is vulnerabilities:web/main critical CVE-2090-11602 || die "conflicting-label phase lacks independent control"
records=$(trivy_invocations "$server_a") || die "cannot read conflicting-label invocations"
jq -e --argjson generation "$TRIVY_GENERATION" --arg a "$image_a" '[.[] | select(.generation == $generation and .image_id != "") | .image_id] == [$a]' <<<"$records" >/dev/null || die "conflicting-label scan did not scan only the control ID"
printf '%s\n' "$report" >"$LOG/trivy-adopted-conflicting-report.json" || die "cannot save conflicting-label evidence"
pass "adopted environment-only tasks are scanned and counted; conflicting tasks are excluded while independent control scans"


# 11. Disable, restart, and advance with no workers, collection, checks or recoveries.
trivy_setup disabled --disable-trivy || die "cannot disable Trivy"
restart_scanner_agent || die "cannot restart disabled agent"
wait_trivy_state 'removed scanner checks' check_names_absent || die "disabled checks remain"
before=$(trivy_invocation_count "$server_a" all) || die "cannot count final invocations"
records=$(trivy_invocations "$server_a") || die "cannot read final priority evidence"
jq -e 'length > 0 and all(.nice == 19 and .io_class == 3)' <<<"$records" >/dev/null || die "an invocation missed low priorities"
report_before=$(trivy_report "$server_a") || die "cannot capture disabled report"
host=$(inside "$server_a" hostname) || die "cannot read scanner hostname"
clock=$(trivy_clock_state) || die "cannot capture disabled clock traffic"
reads_before=$(jq -er --arg host "$host" '.reads[$host]' <<<"$clock") || die "no host clock evidence"
now=$(curl --noproxy '*' -fsS "$TRIVY_CLOCK_URL/now") || die "cannot read current scanner time"
next=$(date -u -d "$now + 1 day" +%Y-%m-%dT%H:%M:%SZ) || die "cannot calculate disabled boundary"
advance_trivy_slot "$next" || die "cannot advance disabled clock"
check_names_absent || die "advance recreated disabled checks"
[ "$(trivy_invocation_count "$server_a" all)" = "$before" ] || die "disabled scanner invoked Trivy"
[ "$(trivy_report "$server_a")" = "$report_before" ] || die "disabled scanner wrote a report"
clock=$(trivy_clock_state) || die "cannot read disabled clock traffic"
[ "$(jq -er --arg host "$host" '.reads[$host]' <<<"$clock")" = "$reads_before" ] || die "disabled scanner or collector polled clock"
config=$(inside "$server_a" cat /etc/kedgr/agent.json) || die "cannot read disabled settings"
jq -e '.cluster.trivy == null' <<<"$config" >/dev/null || die "disabled setting persisted as enabled"
assert_deliveries ok 1
pass "step 11: disabling survives restart and a daily boundary without scanner, collector, stale checks or synthetic recovery"
finish
