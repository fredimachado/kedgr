#!/bin/bash
# Move an environment between two servers with kedgr migrate, through the real CLI against the real agents: a move that
# fails before the fence restores the old server, the stopped copy a given-up move leaves on the new server stays through
# --abort and --cleanup removes it, a finished move carries the images by digest, the volumes, the secret
# and the history, a second run finds the move done, and --cleanup removes the old copy, including A's stopped hook
# container and the empty directories. Then the environment moves back,
# that move is cut after the new server sealed it, the new server's key is rotated twice, and the retry finishes it. The
# last cleanup first fails on a volume in use, which leaves the copy, and then removes it.
set -euo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"
umask 077

migrate_build_home=$HOME
TWO_SERVERS_NAME="migrate"
. "$(dirname "$0")/../two-servers.sh"
# two-servers.sh already isolates HOME; run.sh looks for this line in every scenario that runs setup.
export HOME="$FS_HOME"

# The notes image is pushed under a tag of this run's project. Only a local tag this run made is removed on exit.
notes_repo="$REG/$PROJECT/notes"
notes_tag="$notes_repo:stable"
tagged=
# The background kedgr migrate and docker events reader of step 9 each lead their own process group: setsid runs in place
# in a background child, which never leads one, so $! is the process and its group. Teardown ends each with every child
# it started, then reaps it, before the servers and the private directory go.
back=
events_pid=
# stop_events: ends the events reader inside A through its pid file, then the local fixture and docker clients.
stop_events() {
  [ -n "$events_pid" ] || return 0
  bash "$fixture" exec "$server_a" sh -c 'kill "$(cat /run/kedgr-e2e-events.pid)"' </dev/null >/dev/null 2>&1 || true
  kill -KILL -- "-$events_pid" 2>/dev/null || kill -KILL "$events_pid" 2>/dev/null || true
  wait "$events_pid" 2>/dev/null || true
  events_pid=
}
migrate_cleanup() {
  local rc=$?
  stop_events
  if [ -n "$back" ]; then
    echo "teardown: stopping the background kedgr migrate (pid $back) and its children" >&2
    kill -KILL -- "-$back" 2>/dev/null || kill -KILL "$back" 2>/dev/null || true
    wait "$back" 2>/dev/null || true
  fi
  [ -z "$tagged" ] || d rmi "$notes_tag" >/dev/null 2>&1 || echo "could not remove the local tag $notes_tag" >&2
  two_servers_cleanup "$rc"
}
trap migrate_cleanup EXIT
images=$(complete_listing d image ls --filter "reference=$notes_tag" --format '{{.Repository}}:{{.Tag}}') ||
  die "could not list the local images"
[ -z "$images" ] || die "the local tag $notes_tag already exists"
# The tag was absent, so from here any tag of that name is this run's. push_notes runs in a command substitution, where
# setting tagged would not reach the EXIT trap.
tagged=yes
# push_notes DIGEST: pushes the web image of DIGEST as notes:stable and prints the pushed digest.
push_notes() {
  d pull -q "$REG/e2e/web@$1" >/dev/null
  d tag "$REG/e2e/web@$1" "$notes_tag"
  d push -q "$notes_tag" >/dev/null
  d image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$notes_tag" | sed -n "s#^$notes_repo@##p" | sed -n '1p'
}
notes_v1=$(push_notes "$WEB_V1_DIGEST")
[ -n "$notes_v1" ] || die "could not push notes v1"

start_server "$server_a"
start_server "$server_b"
ip_a=$(bash "$fixture" ip "$server_a")
ip_b=$(bash "$fixture" ip "$server_b")
inside "$server_a" docker swarm init --advertise-addr "$ip_a" >/dev/null </dev/null

network="custom-$ENVN"
app_secret=migrate-app-secret
cat <<YML | write_manifest
project: $PROJECT
network: $network
probes:
  web-up:
    service: {app: web, role: main, port: 80, path: /}
    interval: 5s
    timeout: 2s
apps:
  web:
    kind: image
    image: $REG/e2e/web
    env:
      secret: [MOVE_SECRET]
    hooks:
      post_deploy:
        - run: ["sh", "-c", "true"]
    roles:
      main:
        volumes: ["data:/usr/share/nginx/html"]
        entrypoint:
          - sh
          - -ec
          - |
            printf '%s' "\$MOVE_SECRET" | sha256sum > /usr/share/nginx/html/move-secret.sha256
            exec nginx -g 'daemon off;'
        # A hold file in the volume makes a new container wait for /tmp/ready, which the scenario creates: the second move
        # is cut while the new server starts web. The long start period keeps a held container starting rather than
        # unhealthy, so Swarm does not replace it before the scenario touches /tmp/ready.
        health:
          test: ["CMD-SHELL", "test -e /tmp/ready || test ! -e /usr/share/nginx/html/hold"]
          interval: 2s
          timeout: 2s
          start_period: 300s
          retries: 3
  notes:
    kind: compose
    file: notes.yml
    stateful: true
YML
# notes' named volume exists only on this run's two servers, which start_server made fresh, so the host daemon's
# refuse_existing_volume check does not apply to it.
printf '%s\n' "services:" "  notes:" "    image: $notes_tag" "    pull_policy: always"   '    entrypoint: ["tail", "-f", "/dev/null"]' '    volumes: ["store:/store"]' "volumes:" "  store: {}" > "$MAN/notes.yml"
cd "$MAN"

cfg="$private/cli.json"
setup_on() {
  local server=$1 ip=$2 token token_env
  shift 2
  if ! "$BIN" setup -e "$ENVN" --host "ops@$server" --listen "$ip:7710" \
    --config "$cfg" --binary "$BIN" --no-install-docker --json "$@" \
    </dev/null > "$private/setup.json" 2>"$LOG/migrate-setup-$server.stderr"; then
    jq -r '.steps[]? | select(.status == "failed") | "\(.step): \(.detail)"' "$private/setup.json" >&2
    die "setup failed on $server"
  fi
  token=$(jq -er '.token | select(startswith("bty."))' "$private/setup.json")
  token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg")
  export "$token_env=$token"
  admin_token=$token
}
cli() { local cmd=$1; shift; "$BIN" "$cmd" -e "$ENVN" --config "$cfg" "$@"; }
# on CONFIG CMD ARGS: a command against the agent CONFIG names.
on() { local config=$1 cmd=$2; shift 2; "$BIN" "$cmd" -e "$ENVN" --config "$config" "$@"; }
# config_for IP: a copy of the CLI configuration whose entry names the agent at IP.
config_for() {
  local out="$private/cli-$1.json"
  jq --arg p "$PROJECT" --arg e "$ENVN" --arg u "http://$1:7710" '.projects[$p].environments[$e].url = $u' "$cfg" > "$out"
  printf '%s\n' "$out"
}
entry_url() { jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].url' "$cfg"; }
# migrate_cmd ARGS: sets cmd to one kedgr migrate --json command line. A move installs this build without installing
# Docker; --cleanup and --abort take neither flag.
migrate_cmd() {
  local arg install=(--binary "$BIN" --no-install-docker)
  for arg in "$@"; do [ "$arg" != --cleanup ] && [ "$arg" != --abort ] || install=(); done
  cmd=("$BIN" migrate -e "$ENVN" --config "$cfg" "${install[@]}" --json "$@")
}
# migrate NAME ARGS: one kedgr migrate --json run; its exit code is in $code and its report in $private/NAME.json.
migrate() {
  local name=$1
  shift
  migrate_cmd "$@"
  code=0
  "${cmd[@]}" </dev/null > "$private/$name.json" 2>"$LOG/migrate-$name.stderr" || code=$?
  cp "$private/$name.json" "$LOG/migrate-$name.json"
}
# tuidriver_command quotes each argument for the driver's splitCommand parser.
tuidriver_command() {
  local arg sep=
  for arg in "$@"; do
    arg=${arg//\\/\\\\}
    arg=${arg//\"/\\\"}
    printf '%s"%s"' "$sep" "$arg"
    sep=' '
  done
}
# migrate_tty NAME LAST CODE ARGS: capture the last screen of a migrate run and check its exit code.
# The driver writes the snapshot to $LOG/tui-NAME/out/end.txt and leaves its own exit code in $code.
migrate_tty() {
  local last=$2 want=$3 dir=$LOG/tui-$1 token_env
  shift 3
  mkdir "$dir"
  token_env=$(jq -er --arg p "$PROJECT" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$cfg")
  jq -n --arg last "$last" --argjson code "$want" \
    '[{wait_text: $last, timeout: "600s"}, {snapshot: "end"}, {expect_exit: $code, timeout: "60s"}]' > "$dir/script.json"
  code=0
  "$TUI_BIN" --command "$(tuidriver_command "$BIN" migrate -e "$ENVN" --config "$cfg" --binary "$BIN" --no-install-docker "$@")" --size 160x100 \
    --script "$dir/script.json" --out "$dir/out" --timeout 700s --redact-env "$token_env" > "$dir/driver.log" 2>&1 || code=$?
}
stopped_at() { jq -r '.stopped_at // ""' "$private/$1.json"; }
messages() { jq -r '.messages[]?' "$private/$1.json"; }
step_detail() { jq -r --arg s "$2" '.steps[] | select(.step == $s) | .detail' "$private/$1.json"; }
step_status() { jq -r --arg s "$2" '.steps[] | select(.step == $s) | .status' "$private/$1.json"; }
handoff() {
  curl_local --fail --header @- "http://$1:7710/v1/projects/$PROJECT/environments/$ENVN/handoff" \
    < <(printf 'Authorization: Bearer %s\n' "$admin_token")
}
service_image() {
  inside "$1" docker service inspect "$NETWORK-web-main" --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' </dev/null
}
# notes_container SERVER: the one running notes container.
notes_container() {
  local ids
  ids=$(complete_listing inside "$1" docker ps -q --filter "label=com.docker.compose.project=$NETWORK-notes") || return 1
  [ "$(wc -w <<<"$ids")" -eq 1 ] || return 1
  printf '%s\n' "$ids"
}
notes_image() { inside "$1" docker inspect --format '{{.Image}}' "$(notes_container "$1")" </dev/null; }
read_web() { on "$1" exec web -i -- cat "/usr/share/nginx/html/$2" </dev/null; }
read_notes() { inside "$1" docker exec "$(notes_container "$1")" cat "/store/$2" </dev/null; }
volume_labels() { inside "$1" docker volume inspect --format '{{json .Labels}}' "$2" </dev/null | jq -cS .; }
# doctor CONFIG: the doctor's JSON report; the doctor exits 1 when a check fails, which some steps expect.
doctor() { on "$1" doctor --json || [ $? -eq 1 ]; }
handoff_check() { doctor "$1" | jq -c '[.checks[] | select(.name == "handoff")]'; }
# assert_no_compose_drift CONFIG LABEL: doctor reports no failing drift check for the Compose apps, and a plain
# deploy --dry-run of the stateful Compose app plans keep with no blocker.
assert_no_compose_drift() {
  local config=$1 label=$2 doc plan
  doc=$(doctor "$config") || die "$label: could not read doctor JSON"
  [ -n "$doc" ] || die "$label: doctor returned empty output"
  jq -e 'any(.checks[]; .name == "drift:notes" and .ok) and all(.checks[]; (.name | startswith("drift:") | not) or .ok)' <<<"$doc" >/dev/null ||
    die "$label: doctor reported drift: $(jq -c '[.checks[] | select(.name | startswith("drift:"))]' <<<"$doc")"
  plan=$(on "$config" deploy notes --dry-run --json) || die "$label: plain deploy --dry-run of notes failed"
  [ -n "$plan" ] || die "$label: plain deploy --dry-run of notes returned empty output"
  jq -e '.compose.services == [{"name":"notes","action":"keep"}] and ((.compose.blockers // []) | length == 0) and ((.blockers // []) | length == 0)' <<<"$plan" >/dev/null ||
    die "$label: plain deploy --dry-run of notes did not plan keep with no blocker: $plan"
}
# entries SERVER DIR: the names in DIR on SERVER, one per line. It fails unless DIR exists and its listing is complete
# (complete_listing), so an absence is read from a complete listing of a known directory, never from a failed command.
entries() {
  local names
  names=$(complete_listing inside "$1" find "$2" -mindepth 1 -maxdepth 1 -printf '%f\n') || die "could not list $2 on $1"
  printf '%s\n' "$names"
}
# has_entry SERVER DIR NAME: DIR's listing on SERVER holds exactly NAME. Called as a condition, where set -e is off, it
# ends the run itself when the listing fails.
has_entry() {
  local names
  names=$(entries "$1" "$2") || die "could not list $2 on $1"
  grep -Fxq -- "$3" <<<"$names"
}
# listing SERVER WHAT ARGS: the output of one docker listing on SERVER; a listing that fails or warns ends the run.
listing() {
  local server=$1 what=$2 out
  shift 2
  out=$(complete_listing inside "$server" docker "$@") || die "could not list $what on $server"
  printf '%s\n' "$out"
}
history_of() { on "$1" history "$2" --json | jq -cS .; }
stateful_line="if kedgr doctor reports drift for a stateful Compose app after the move, deploy it once with --allow-recreate"

# 1. Setup and both apps on A, with seeds in both volumes.
setup_on "$server_a" "$ip_a"
test -f "$(jq -er '.key_copy | strings' "$private/setup.json")" || die "setup on A did not save the key"
cfg_a=$(config_for "$ip_a")
printf '%s' "$app_secret" | cli secret set MOVE_SECRET
printf '%s' "$app_secret" | sha256sum > "$private/expected-secret.sha256"
cli deploy web --version "$WEB_V1_DIGEST" >/dev/null
cli deploy notes >/dev/null
hook_a=$(listing "$server_a" "web's post-deploy hook" ps -aq --no-trunc --filter label=kedgr.oneoff=post_hook --filter "label=kedgr.environment=$ENVN")
[ -n "$hook_a" ] && [ "$(wc -l <<<"$hook_a")" -eq 1 ] || die "expected exactly one post-deploy hook container on A: $hook_a"
hook_name=$(inside "$server_a" docker inspect --format '{{.Name}}' "$hook_a" </dev/null)
hook_name=${hook_name#/}
[ -n "$hook_name" ] || die "A's post-deploy hook container has no name"
pass "A's two-label listing found one post-deploy hook: $hook_name ($hook_a)"
printf 'web %s/%s\n\0\377\n' "$PROJECT" "$ENVN" > "$private/web-seed"
printf 'notes %s/%s\n\377\0\n' "$PROJECT" "$ENVN" > "$private/notes-seed"
cli exec web -i -- sh -c 'cat > /usr/share/nginx/html/seed.bin' < "$private/web-seed"
inside "$server_a" docker exec -i "$(notes_container "$server_a")" sh -c 'cat > /store/seed.bin' < "$private/notes-seed"
web_image=$(service_image "$server_a")
[ "$web_image" = "$REG/e2e/web@$WEB_V1_DIGEST" ] || die "A deployed web as $web_image"
img_a=$(notes_image "$server_a")
[ -n "$img_a" ] || die "could not read A's notes image"
history_web=$(history_of "$cfg" web)
history_notes=$(history_of "$cfg" notes)
read_web "$cfg" move-secret.sha256 > "$private/served-secret.sha256"
cmp -s "$private/expected-secret.sha256" "$private/served-secret.sha256" || die "A served another secret digest"
pass "A serves both apps with their seeds and the secret"

# The old-code proof can run only the new phase after the same isolated setup and seeded apps.
# Normal 101 runs still execute every existing part, including the post-seal interruption below.
if [ "${E2E_MIGRATE_PRESEAL_ONLY:-0}" = 1 ]; then
  . "$(dirname "$0")/../rollout-pause.sh"
  . "$(dirname "$0")/../migrate-preseal.sh"
  prove_preseal_pause
  migrate preseal-finish --host "ops@$server_b" --listen "$ip_b:7710"
  [ "$code" -eq 0 ] || die "restored pre-seal migration did not finish"
  pass "restored pre-seal migration finishes"
  finish
  exit 0
fi
# 2. notes:stable now names another image: a move must start notes from the digest A runs.
notes_v2=$(push_notes "$WEB_V2_DIGEST")
[ -n "$notes_v2" ] && [ "$notes_v2" != "$notes_v1" ] || die "could not push notes v2"

# 3. A dry run changes nothing on either server.
migrate dry --host "ops@$server_b" --listen "$ip_b:7710" --dry-run
[ "$code" -eq 0 ] || die "the dry run exited $code: $(cat "$LOG/migrate-dry.stderr")"
jq -e 'any(.steps[]; .step == "park")' "$private/dry.json" >/dev/null || die "the dry run did not plan the park"
[ "$(handoff_check "$cfg")" = "[]" ] || die "the dry run left a handoff row on A"
# B is fresh: no Kedgr directory may appear under /var/lib.
if has_entry "$server_b" /var/lib kedgr; then die "the dry run left state on B"; fi
copy=$(jq -cr '.volumes.copy' "$private/dry.json")
data_volume=$(jq -er '.[] | select(endswith("data"))' <<<"$copy")
store_volume=$(jq -er '.[] | select(endswith("store"))' <<<"$copy")
labels_a=$(volume_labels "$server_a" "$store_volume")
# B has no kedgr yet, so the dry run cannot read B's volumes and says so.
grep -Fxq -e "the kedgr on the new server cannot check its volumes; the move checks them before it stops the apps" \
  -e "Docker does not run on the new server, so its volumes could not be checked; the move checks them before it stops the apps" <<<"$(messages dry)" ||
  die "the dry run on fresh B does not say it could not check the volumes: $(messages dry)"
pass "the dry run plans the move and changes nothing"

# assert_restored NAME [LAST]: after a failed move, A serves both apps as before and is the CLI's server.
assert_restored() {
  local last
  if [ $# -ge 2 ]; then last=$2; else last=$(messages "$1" | tail -n 1); fi
  [ "$last" = "$stateful_line" ] || die "$1: the output does not end with the stateful line"
  [ "$(entry_url)" = "http://$ip_a:7710" ] || die "$1: the CLI configuration no longer names A"
  [ "$(handoff_check "$cfg")" = "[]" ] || die "$1: A's doctor still shows a handoff"
  read_web "$cfg" seed.bin > "$private/served" && cmp -s "$private/web-seed" "$private/served" ||
    die "$1: A does not serve the web seed"
  read_notes "$server_a" seed.bin > "$private/served" && cmp -s "$private/notes-seed" "$private/served" ||
    die "$1: A's notes lost its seed"
  [ "$(notes_image "$server_a")" = "$img_a" ] || die "$1: A's notes runs another image"
  assert_no_compose_drift "$cfg" "$1"
}

# 4. A failure before the fence restores A: a pull B cannot make. A volume B already holds then stops the move before A
# stops anything.
# Neither server reaches the registry until A is shown restored, so A restores from its local images without a pull.
close_forward "$server_a"
close_forward "$server_b"

# 4a. A move given up on B leaves B's stopped copy; --abort discards what it imported, and --cleanup removes the copy and
# retires B's agent, keeping a volume no move created. It ends with B retired, so the pull run below installs B again
# and leaves the copy step 5 replaces.
parked_line="the new server keeps this move's stopped copy and the environment's key for a retry; kedgr migrate --cleanup with the new server's --host or --server removes it"
migrate given-up --host "ops@$server_b" --listen "$ip_b:7710"
[ "$code" -eq 1 ] && [ "$(stopped_at given-up)" = pull ] || die "the given-up move: exit $code, stopped at $(stopped_at given-up)"
messages given-up | grep -Fx >/dev/null -- "$parked_line" || die "the given-up move does not say B keeps its stopped copy: $(messages given-up)"
assert_restored given-up
migrate abort-b --abort --host "ops@$server_b"
[ "$code" -eq 0 ] && [ "$(step_status abort-b discard)" = changed ] ||
  die "--abort did not discard what B imported: exit $code, $(step_status abort-b discard): $(step_detail abort-b discard)"
messages abort-b | grep -Fx >/dev/null -- "$parked_line" || die "--abort does not say B keeps its stopped copy: $(messages abort-b)"
has_entry "$server_b" "/var/lib/kedgr/environments/$PROJECT" "$ENVN" || die "--abort removed B's stopped copy"
# setup --remove does not ask A, so it leaves B's copy to the cleanup, although it is B's last environment.
for preview in --dry-run ''; do
  if out=$("$BIN" setup --remove -e "$ENVN" --host "ops@$server_b" --config "$cfg" ${preview:+"$preview"} </dev/null 2>&1); then
    die "setup --remove ${preview:-without --dry-run} accepted B's stopped copy"
  fi
  grep -Fq "is the stopped copy of a move to this server: finish the move with kedgr migrate or, if the move was given up, remove this copy with kedgr migrate --cleanup" <<<"$out" ||
    die "setup --remove ${preview:-without --dry-run} on B's stopped copy: $out"
  has_entry "$server_b" "/var/lib/kedgr/environments/$PROJECT" "$ENVN" || die "the refused setup --remove removed B's stopped copy"
done
pass "setup --remove sends B's stopped copy to kedgr migrate --cleanup"
keep_volume="$PROJECT-$ENVN-keep"
# B is a fresh fixture server, so the name cannot already exist there; the owner label proves it is this run's.
inside "$server_b" docker volume create --label "kedgr.e2e.owner=$nonce" "$keep_volume" >/dev/null </dev/null
migrate cleanup-b-dry --cleanup --host "ops@$server_b" --dry-run
[ "$code" -eq 0 ] || die "the dry run of B's cleanup exited $code: $(jq -c '[.steps[] | select(.status == "failed")]' "$private/cleanup-b-dry.json")"
[ "$(step_status cleanup-b-dry discard)" = would_change ] || die "the dry run of B's cleanup does not plan the discard"
has_entry "$server_b" "/var/lib/kedgr/environments/$PROJECT" "$ENVN" || die "the dry run removed B's stopped copy"
[ "$(inside "$server_b" systemctl is-active kedgr.service </dev/null || true)" = active ] || die "the dry run stopped B's agent"
# The cleanup runs as text, which shows each step and ends with the summary a --json report leaves out.
code=0
"$BIN" migrate -e "$ENVN" --config "$cfg" --cleanup --host "ops@$server_b" </dev/null > "$private/cleanup-b-parked.out" 2>"$LOG/migrate-cleanup-b-parked.stderr" || code=$?
cp "$private/cleanup-b-parked.out" "$LOG/migrate-cleanup-b-parked.out"
[ "$code" -eq 0 ] || die "the cleanup of B's stopped copy exited $code: $(cat "$private/cleanup-b-parked.out")"
grep -Fxq "cleanup of $PROJECT/$ENVN: done" "$private/cleanup-b-parked.out" || die "the cleanup of B's stopped copy does not end done"
# Each step is one line, "MARK STEP  DETAIL": the check confirms with A, the discard follows it, and the decommission
# ends with the directories; no containers step runs.
check_at=$(grep -nE '^[^ ]+ check +the old server gave up the move of this copy$' "$private/cleanup-b-parked.out" | cut -d: -f1)
discard_at=$(grep -nE '^[^ ]+ discard +removed the volumes this move imported$' "$private/cleanup-b-parked.out" | cut -d: -f1)
[ -n "$check_at" ] && [ "$discard_at" = $((check_at + 1)) ] ||
  die "the cleanup did not confirm with A, then discard what the move imported: $(cat "$private/cleanup-b-parked.out")"
grep -Eq '^[^ ]+ directories +' "$private/cleanup-b-parked.out" || die "the cleanup did not remove the empty directories"
if grep -Eq '^[^ ]+ containers +' "$private/cleanup-b-parked.out"; then die "the parked cleanup ran the containers step"; fi
# #469 removes the emptied directories: read their absence from the listing of the surviving parent.
if has_entry "$server_b" /var/lib/kedgr/environments "$PROJECT"; then die "B kept the project's directory"; fi
[ "$(inside "$server_b" systemctl is-active kedgr.service </dev/null || true)" = inactive ] || die "B's agent still runs"
[ "$(inside "$server_b" systemctl is-enabled kedgr.service </dev/null || true)" = disabled ] || die "B's agent is still enabled"
names=$(entries "$server_b" /etc/kedgr)
if grep -Fxq agent.json <<<"$names"; then die "B kept agent.json in place"; fi
[ "$(grep -c '^agent\.json\.retired-' <<<"$names")" -eq 1 ] || die "B's agent.json was not kept aside once: $names"
volumes=$(listing "$server_b" volumes volume ls -q)
grep -Fxq -- "$keep_volume" <<<"$volumes" || die "the cleanup removed a volume no move created"
owner=$(inside "$server_b" docker volume inspect --format '{{index .Labels "kedgr.e2e.owner"}}' "$keep_volume" </dev/null)
[ "$owner" = "$nonce" ] || die "the kept volume is not this run's"
inside "$server_b" docker volume rm "$keep_volume" >/dev/null </dev/null
pass "--cleanup removed the stopped copy a given-up move left on B, and kept a volume no move created"

migrate_tty pull "$stateful_line" 1 --host "ops@$server_b" --listen "$ip_b:7710"
pull_end=$LOG/tui-pull/out/end.txt
[ "$code" -eq 0 ] || die "the move without the registry: terminal driver exited $code: $(cat "$LOG/tui-pull/driver.log")"
grep -Fxq "move of $PROJECT/$ENVN: stopped at pull" "$pull_end" || die "the move without the registry did not stop at pull"
grep -Fq "image pull failed" "$pull_end" || die "the pull failure is not named"
grep -Eq '^changed park +stopped the environment on the old server \([0-9]+\.[0-9]s\)$' "$pull_end" || die "park line has no duration"
grep -Eq '^changed resume +gave up the move on the old server \([0-9]+\.[0-9]s\)$' "$pull_end" || die "resume line has no duration"
grep -Eq '^changed restore +started the apps on the old server again \([0-9]+\.[0-9]s\)$' "$pull_end" || die "restore line has no duration"
grep -Eq '^changed discard +discarded what the move imported on the new server \([0-9]+\.[0-9]s\)$' "$pull_end" || die "discard line has no duration"
# The terminal wraps long lines, so the guidance is matched without whitespace.
tr -d '[:space:]' < "$pull_end" | grep -F >/dev/null -- "$(tr -d '[:space:]' <<<"$parked_line")" ||
  die "the pull run does not say B keeps its stopped copy"
assert_restored pull "$(tail -n 1 "$pull_end")"
pass "a pull B cannot make leaves A restored without the registry"

open_forward "$server_a"
open_forward "$server_b"
# The pull run installed this build on B, so B's kedgr answers the volume check of the dry run too.
inside "$server_b" docker volume create --label "kedgr.e2e.owner=$nonce" "$data_volume" >/dev/null </dev/null
inside "$server_b" sh -c 'printf blocker > "$(docker volume inspect --format "{{.Mountpoint}}" "$1")/blocker.bin"' sh "$data_volume" </dev/null
foreign_line="volume $data_volume exists on the new server and was not created by this move: remove it by hand if it holds nothing you need"
notes_before=$(notes_container "$server_a") || die "could not read A's notes container"
web_before=$(history_of "$cfg" web)
for run in blockdry volumes; do
  extra=()
  [ "$run" = volumes ] || extra=(--dry-run)
  migrate "$run" --host "ops@$server_b" --listen "$ip_b:7710" "${extra[@]}"
  [ "$code" -eq 1 ] && [ "$(stopped_at "$run")" = decide ] || die "the $run run against B's volume: exit $code, stopped at $(stopped_at "$run")"
  [ "$(messages "$run")" = "$foreign_line" ] || die "the $run run does not name B's volume: $(messages "$run")"
  jq -e 'all(.steps[]; .step != "park" and .step != "discard")' "$private/$run.json" >/dev/null || die "the $run run parked or discarded"
done
[ "$(handoff_check "$cfg")" = "[]" ] || die "the refused move left a handoff row on A"
[ "$(notes_container "$server_a")" = "$notes_before" ] || die "the refused move restarted A's notes"
[ "$(history_of "$cfg" web)" = "$web_before" ] || die "the refused move recorded a start on A"
[ "$(inside "$server_b" cat "$(inside "$server_b" docker volume inspect --format '{{.Mountpoint}}' "$data_volume" </dev/null)/blocker.bin" </dev/null)" = blocker ] ||
  die "the refused move changed the blocker"
owner=$(inside "$server_b" docker volume inspect --format '{{index .Labels "kedgr.e2e.owner"}}' "$data_volume" </dev/null)
[ "$owner" = "$nonce" ] || die "the blocker is not this run's"
inside "$server_b" docker volume rm "$data_volume" >/dev/null </dev/null
pass "a volume B already holds stops the dry run and the move before A stops anything, and stays as it was"

# An app pinned with placement.server to A's name stops both the dry run and the move at decide before A stops anything,
# because B's agent will be named B. Redeploying without the pin lets the dry run pass; removing the temporary app
# restores the original manifest for the move below.
cat <<YML > "$MAN/kedgr.$ENVN.yml"
servers:
  $server_a:
    ssh: ops@$server_a
    address: $ip_a
apps:
  pinned:
    kind: image
    image: $REG/e2e/web
    placement:
      server: $server_a
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
cli deploy pinned --version "$WEB_V1_DIGEST" >/dev/null
pin_line="app pinned: its placement names server $server_a, but the new server's agent is named $server_b: deploy the app without placement.server before the move"
notes_before=$(notes_container "$server_a") || die "could not read A's notes container"
web_before=$(history_of "$cfg" web)
for run in pindry pin; do
  extra=()
  [ "$run" = pin ] || extra=(--dry-run)
  migrate "$run" --host "ops@$server_b" --listen "$ip_b:7710" "${extra[@]}"
  [ "$code" -eq 1 ] && [ "$(stopped_at "$run")" = decide ] || die "the $run run against pinned app: exit $code, stopped at $(stopped_at "$run")"
  [ "$(messages "$run")" = "$pin_line" ] || die "the $run run does not name the pinned server: $(messages "$run")"
  jq -e 'all(.steps[]; .step != "park" and .step != "discard")' "$private/$run.json" >/dev/null || die "the $run run parked or discarded"
done
[ "$(handoff_check "$cfg")" = "[]" ] || die "the placement-refused move left a handoff row on A"
[ "$(notes_container "$server_a")" = "$notes_before" ] || die "the placement-refused move restarted A's notes"
[ "$(history_of "$cfg" web)" = "$web_before" ] || die "the placement-refused move recorded a start on A"
cat <<YML > "$MAN/kedgr.$ENVN.yml"
apps:
  pinned:
    kind: image
    image: $REG/e2e/web
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
cli deploy pinned --version "$WEB_V1_DIGEST" >/dev/null
migrate pinok --host "ops@$server_b" --listen "$ip_b:7710" --dry-run
[ "$code" -eq 0 ] || die "the dry run after dropping placement.server exited $code: $(messages pinok)"
cli remove pinned </dev/null >/dev/null
rm -f "$MAN/kedgr.$ENVN.yml"
pass "an app pinned with placement.server stops the dry run and the move at decide, and unpinning unblocks the dry run"

# An app with placement.labels that B's Swarm node lacks stops both the dry run and the move at decide before A stops
# anything. Redeploying without placement.labels lets the dry run pass; removing the temporary app and A's label
# restores the original environment for the move below.
node_a=$(inside "$server_a" docker info --format '{{.Swarm.NodeID}}' </dev/null) || die "could not read A's Swarm node ID"
[ -n "$node_a" ] || die "A's Swarm node ID is empty"
inside "$server_a" docker node update --label-add tier=api "$node_a" >/dev/null </dev/null || die "could not label A with tier=api"
cat <<YML > "$MAN/kedgr.$ENVN.yml"
apps:
  labelled:
    kind: image
    image: $REG/e2e/web
    roles:
      api:
        placement:
          labels:
            tier: api
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
cli deploy labelled --version "$WEB_V1_DIGEST" >/dev/null
label_line="app labelled role api: its placement needs labels tier=api, which the new server's node lacks: label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move"
notes_before=$(notes_container "$server_a") || die "could not read A's notes container"
web_before=$(history_of "$cfg" web)
for run in labeldry label; do
  extra=()
  [ "$run" = label ] || extra=(--dry-run)
  migrate "$run" --host "ops@$server_b" --listen "$ip_b:7710" "${extra[@]}"
  [ "$code" -eq 1 ] && [ "$(stopped_at "$run")" = decide ] || die "the $run run against labelled app: exit $code, stopped at $(stopped_at "$run")"
  [ "$(messages "$run")" = "$label_line" ] || die "the $run run does not name the missing label: $(messages "$run")"
  jq -e 'all(.steps[]; .step != "park" and .step != "discard")' "$private/$run.json" >/dev/null || die "the $run run parked or discarded"
done
[ "$(handoff_check "$cfg")" = "[]" ] || die "the label-refused move left a handoff row on A"
[ "$(notes_container "$server_a")" = "$notes_before" ] || die "the label-refused move restarted A's notes"
[ "$(history_of "$cfg" web)" = "$web_before" ] || die "the label-refused move recorded a start on A"
cat <<YML > "$MAN/kedgr.$ENVN.yml"
apps:
  labelled:
    kind: image
    image: $REG/e2e/web
    roles:
      api:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
cli deploy labelled --version "$WEB_V1_DIGEST" >/dev/null
migrate labelok --host "ops@$server_b" --listen "$ip_b:7710" --dry-run
[ "$code" -eq 0 ] || die "the dry run after dropping placement.labels exited $code: $(messages labelok)"
cli remove labelled </dev/null >/dev/null
inside "$server_a" docker node update --label-rm tier "$node_a" >/dev/null </dev/null || die "could not remove tier label from A"
rm -f "$MAN/kedgr.$ENVN.yml"
pass "an app with placement.labels B's node lacks stops the dry run and the move at decide, and dropping them unblocks the dry run"

# 5. Pre-seal refusal is a separate controlled fixture phase; step 9 remains the post-seal recovery test.
. "$(dirname "$0")/../rollout-pause.sh"
. "$(dirname "$0")/../migrate-preseal.sh"
prove_preseal_pause
migrate move --host "ops@$server_b" --listen "$ip_b:7710"
[ "$code" -eq 0 ] || die "the move exited $code: $(jq -c '[.steps[] | select(.status == "failed")]' "$private/move.json")"
grep -Fq "replaced a stopped copy of an earlier attempt" "$private/preseal.json" || die "B's install did not replace the earlier copy"
[ "$(messages move | grep -Fx -- "$stateful_line")" = "$stateful_line" ] || die "the move does not print the stateful drift guidance"
[ "$(entry_url)" = "http://$ip_b:7710" ] || die "the CLI configuration does not name B"
cli doctor >/dev/null || die "the CLI cannot use B with its token"
networks=$(listing "$server_b" networks network ls --format '{{.Name}}')
grep -Fxq -- "$network" <<<"$networks" || die "B has no $network"
[ "$(service_image "$server_b")" = "$web_image" ] || die "B runs web from another reference"
[ "$(notes_image "$server_b")" = "$img_a" ] || die "B's notes runs another image than A's"
read_web "$cfg" seed.bin > "$private/served" && cmp -s "$private/web-seed" "$private/served" || die "B does not serve the web seed"
read_notes "$server_b" seed.bin > "$private/served" && cmp -s "$private/notes-seed" "$private/served" || die "B's notes lacks the seed"
read_web "$cfg" move-secret.sha256 > "$private/served-secret.sha256"
cmp -s "$private/expected-secret.sha256" "$private/served-secret.sha256" || die "B served another secret digest"
attempt1=$(handoff "$ip_b" | jq -er '.attempt')
labels_b=$(volume_labels "$server_b" "$store_volume")
[ "$(jq -r '."kedgr.handoff-attempt"' <<<"$labels_b")" = "$attempt1" ] || die "B's store is not labelled with the attempt"
[ "$(jq -cS 'del(."kedgr.handoff-attempt")' <<<"$labels_b")" = "$labels_a" ] || die "B's store labels differ from A's: $labels_b, $labels_a"
# Each start after a park records the parked release again: A's two restores in step 4, then B's start.
for app in web notes; do
  before=$history_web
  [ "$app" = web ] || before=$history_notes
  after=$(history_of "$cfg" "$app")
  jq -e --argjson a "$before" '($a - .) == [] and ((. - $a) | length == 3 and all(.digest == ($a | max_by(.id) | .digest)))' <<<"$after" >/dev/null ||
    die "B's history of $app is not A's plus three starts of its release: before $before, after $after"
done
left=$(listing "$server_a" "the environment's containers" ps -a --no-trunc --filter "label=kedgr.project=$PROJECT" --filter "label=kedgr.environment=$ENVN" --format '{{.ID}} {{.Label "kedgr.oneoff"}}')
[ "$left" = "$hook_a post_hook" ] || die "expected only A's stopped hook after the move: $left"
left=$(listing "$server_a" "notes' containers" ps -aq --filter "label=com.docker.compose.project=$NETWORK-notes")
[ -z "$left" ] || die "A still has notes' containers: $left"
left=$(listing "$server_a" "the environment's services" service ls -q --filter "label=kedgr.project=$PROJECT" --filter "label=kedgr.environment=$ENVN")
[ -z "$left" ] || die "A still has the environment's services: $left"
left=$(listing "$server_a" "probe helpers" ps -aq --filter label=kedgr.helper=probe)
[ -z "$left" ] || die "A still runs a probe helper: $left"
doctor "$cfg_a" | jq -e --arg to "$ip_b:7710" 'any(.checks[]; .name == "handoff" and (.detail | startswith("moved to \($to), which has taken over")))' >/dev/null ||
  die "A's doctor does not say B took over"
if out=$(on "$cfg_a" deploy web --version "$WEB_V1_DIGEST" 2>&1); then die "A accepted a deploy after the move"; fi
grep -Fq "the environment moved to another server" <<<"$out" || die "A's deploy refusal: $out"
assert_no_compose_drift "$cfg" "after move to B"
pass "B took over with A's images, volumes, secret and history, no Compose drift, and A refuses deploys"

# 6. Running the move again finds it done.
release_before=$(history_of "$cfg" web | jq -c 'max_by(.id).id')
migrate again --host "ops@$server_b" --listen "$ip_b:7710"
[ "$code" -eq 0 ] && messages again | grep -Fx >/dev/null "the environment is already on the new server" || die "the second run: exit $code"
[ "$(history_of "$cfg" web | jq -c 'max_by(.id).id')" = "$release_before" ] || die "the second run made a release"
pass "a second run finds the environment on B"

# 7. setup --remove on A refuses the moved copy and names the commands that finish it.
if out=$("$BIN" setup --remove -e "$ENVN" --host "ops@$server_a" --config "$cfg_a" </dev/null 2>&1); then
  die "setup --remove removed the moved copy"
fi
grep -Fq "finish the move with kedgr migrate, then remove this copy with kedgr migrate --cleanup" <<<"$out" ||
  die "setup --remove's refusal: $out"
if grep -Fq destroy <<<"$out"; then die "setup --remove's refusal suggests destroy"; fi
pass "setup --remove sends the moved copy to kedgr migrate --cleanup"

# The cleanup dry run names A's hook and leaves it in place.
migrate cleanup-dry --cleanup --host "ops@$server_a" --dry-run
[ "$code" -eq 0 ] || die "the cleanup dry run exited $code"
jq -e --arg n "$hook_name" 'any(.steps[]; .step == "containers" and .status == "would_change" and (.detail | contains($n)))' "$private/cleanup-dry.json" >/dev/null ||
  die "the dry run does not name the hook container: $(step_detail cleanup-dry containers)"
left=$(listing "$server_a" "the hook container" ps -aq --no-trunc --filter "id=$hook_a")
[ "$left" = "$hook_a" ] || die "the dry run removed the hook container"

# 8. --cleanup removes A's copy and retires its agent; a second cleanup finds nothing.
migrate cleanup-a --cleanup --host "ops@$server_a"
[ "$code" -eq 0 ] || die "the cleanup of A exited $code: $(jq -c '[.steps[] | select(.status == "failed")]' "$private/cleanup-a.json")"
volumes=$(listing "$server_a" volumes volume ls -q)
if grep -Fxq -e "$data_volume" -e "$store_volume" <<<"$volumes"; then die "A kept a moved volume"; fi
left=$(listing "$server_a" "the environment's containers" ps -aq --no-trunc --filter "label=kedgr.environment=$ENVN")
[ -z "$left" ] || die "A kept containers of the environment: $left"
step_detail cleanup-a containers | grep -F >/dev/null -- "$hook_name" || die "cleanup does not name the removed hook: $(step_detail cleanup-a containers)"
# Cleanup removes the state, the key and their now-empty directories.
if has_entry "$server_a" /var/lib/kedgr/environments "$PROJECT"; then die "A kept the project's directory"; fi
[ "$(inside "$server_a" systemctl is-active kedgr.service </dev/null || true)" = inactive ] || die "A's agent still runs"
[ "$(inside "$server_a" systemctl is-enabled kedgr.service </dev/null || true)" = disabled ] || die "A's agent is still enabled"
names=$(entries "$server_a" /etc/kedgr)
if grep -Fxq agent.json <<<"$names"; then die "A kept agent.json in place"; fi
[ "$(grep -c '^agent\.json\.retired-' <<<"$names")" -eq 1 ] || die "A's agent.json was not kept aside once: $names"
if grep -Fxq "decommission-$PROJECT.$ENVN.json" <<<"$names"; then die "A kept the decommission record"; fi
migrate cleanup-a2 --cleanup --host "ops@$server_a"
[ "$code" -eq 0 ] && messages cleanup-a2 | grep -F >/dev/null "nothing to clean up" || die "the second cleanup of A: exit $code"
pass "--cleanup removed A's copy and retired its agent"

# 9. The way back is cut after A sealed it: B's agent is stopped while A waits for web, so B cannot record the end.
cli exec web -- touch /tmp/ready </dev/null
cli exec web -- touch /usr/share/nginx/html/hold </dev/null
since=$(inside "$server_a" date +%s </dev/null)
migrate_cmd --host "ops@$server_a" --listen "$ip_a:7710"
setsid "${cmd[@]}" </dev/null > "$private/back.json" 2>"$LOG/migrate-back.stderr" &
back=$!
mkfifo "$private/events"
setsid bash "$fixture" exec "$server_a" sh -c 'echo $$ > /run/kedgr-e2e-events.pid && exec timeout 900 "$@"' sh \
  docker events --since "$since" --filter type=container --filter event=start \
  --filter "label=com.docker.swarm.service.name=$NETWORK-web-main" --format '{{.Actor.ID}}' </dev/null > "$private/events" &
events_pid=$!
exec {events}< "$private/events"
read -r web_container <&"$events" || die "A started no web container"
stop_events
exec {events}<&-
inside "$server_b" systemctl stop kedgr.service </dev/null
inside "$server_a" docker exec "$web_container" touch /tmp/ready </dev/null
code=0
wait "$back" || code=$?
back=
cp "$private/back.json" "$LOG/migrate-back.json"
[ "$code" -eq 1 ] && [ "$(stopped_at back)" = complete ] || die "the cut move back: exit $code, stopped at $(stopped_at back)"
# The move back is a new move from B's sealed arrival; it stopped at complete and says only that (#470).
jq -e '.messages == ["stopped at: complete; run kedgr migrate again to finish"]' "$private/back.json" >/dev/null ||
  die "the cut move back reported: $(jq -c .messages "$private/back.json")"
attempt2=$(handoff "$ip_a" | jq -er 'select(.phase == "arrived" and .completed) | .attempt') || die "A did not seal the move back"
[ "$attempt2" != "$attempt1" ] || die "the move back reused the first attempt"
on "$cfg_a" key rotate >/dev/null
on "$cfg_a" key rotate >/dev/null
pass "A sealed the move back and rotated its key twice"

inside "$server_b" systemctl start kedgr.service </dev/null
# The unit is Type=simple: systemctl start returns once the agent process exists, before it listens. The retry's first
# request goes to B, so wait until B's agent answers /healthz, which it serves only after its startup has settled.
wait_for "B's agent after its restart" curl_local -f -o /dev/null "http://$ip_b:7710/healthz" || die "B's agent did not answer after its restart"
migrate back2 --host "ops@$server_a" --listen "$ip_a:7710"
[ "$code" -eq 0 ] || die "the retry of the move back exited $code: $(jq -c '[.steps[] | select(.status == "failed")]' "$private/back2.json")"
[ "$(entry_url)" = "http://$ip_a:7710" ] || die "the CLI configuration does not name A again"
[ "$(handoff "$ip_b" | jq -r '.attempt + " " + .phase')" = "$attempt2 moved" ] || die "B did not record the second attempt's end"
[ "$(service_image "$server_a")" = "$web_image" ] || die "A runs web from another reference after the move back"
[ "$(notes_image "$server_a")" = "$img_a" ] || die "A's notes runs another image after the move back"
read_web "$cfg" seed.bin > "$private/served" && cmp -s "$private/web-seed" "$private/served" || die "A lost the web seed"
read_notes "$server_a" seed.bin > "$private/served" && cmp -s "$private/notes-seed" "$private/served" || die "A's notes lost the seed"
assert_no_compose_drift "$cfg" "after move back to A"
pass "B accepted A's seal after two key rotations, and A serves the seeds and images with no Compose drift"

# 10. A volume that a container uses fails the purge, which is an operation of B's agent, and B's copy stays. The container
# has none of Kedgr's labels, so cleanup does not remove it.
holder="$PROJECT-$ENVN-purge-holder"
holder_id=$(inside "$server_b" docker create --pull never --name "$holder" --entrypoint true -v "$data_volume:/hold" "$img_a" </dev/null) ||
  die "could not hold $data_volume on B"
[ -n "$holder_id" ] || die "the container that holds $data_volume has no ID"
migrate cleanup-held --cleanup --host "ops@$server_b"
[ "$code" -eq 1 ] && [ "$(stopped_at cleanup-held)" = purge ] || die "the cleanup of a held volume: exit $code, stopped at $(stopped_at cleanup-held)"
[ "$(step_detail cleanup-held purge)" = "agent returned HTTP 400: a volume of the moved copy could not be removed: run kedgr migrate --cleanup again" ] ||
  die "the cleanup of a held volume reported: $(step_detail cleanup-held purge)"
purges=$(curl_local --fail --header @- "http://$ip_b:7710/v1/projects/$PROJECT/environments/$ENVN/history" \
  < <(printf 'Authorization: Bearer %s\n' "$admin_token")) || die "could not read B's operations"
jq -e '[.[] | select(.kind == "handoff_purge") | .state] == ["failed"]' <<<"$purges" >/dev/null || die "B did not record one failed purge: $purges"
volumes=$(listing "$server_b" volumes volume ls -q)
grep -Fxq -- "$data_volume" <<<"$volumes" || die "B lost the held volume"
has_entry "$server_b" /var/lib/kedgr/environments "$PROJECT" || die "the failed cleanup removed B's state"
[ "$(handoff "$ip_b" | jq -r '.attempt + " " + .phase')" = "$attempt2 moved" ] || die "the failed cleanup changed B's move"
inside "$server_b" docker rm "$holder_id" >/dev/null </dev/null || die "could not remove $holder"
pass "a purge that fails is a recorded operation and leaves B's copy"

# --cleanup on B, run again, purges the second move's copy.
migrate cleanup-b --cleanup --host "ops@$server_b"
[ "$code" -eq 0 ] || die "the cleanup of B exited $code: $(jq -c '[.steps[] | select(.status == "failed")]' "$private/cleanup-b.json")"
volumes=$(listing "$server_b" volumes volume ls -q)
if grep -Fxq -e "$data_volume" -e "$store_volume" <<<"$volumes"; then die "B kept a moved volume"; fi
[ "$(jq -r '.steps[] | select(.step == "containers") | .status + " " + .detail' "$private/cleanup-b.json")" = "ok no stopped one-off containers of $PROJECT/$ENVN" ] ||
  die "B's cleanup did not report zero candidates: $(step_detail cleanup-b containers)"
if has_entry "$server_b" /var/lib/kedgr/environments "$PROJECT"; then die "B kept the project's directory"; fi
labels=$(volume_labels "$server_a" "$store_volume")
[ "$(jq -r '."kedgr.handoff-attempt"' <<<"$labels")" = "$attempt2" ] || die "A's store is not labelled with the second attempt"
pass "--cleanup on B removed the second move's copy"
finish
