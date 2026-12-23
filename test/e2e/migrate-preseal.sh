#!/bin/bash
# Source from 101 after two-servers; all files and the gate binary belong to that fixture's private directory.
preseal_docker() { inside "$server_b" docker "$@" </dev/null; }
# A paused start-first update keeps starting containers that never become healthy; only the
# healthy originals stay stable, so identity checks compare that set alone.
preseal_ids() { complete_listing preseal_docker ps -q --no-trunc --filter "label=com.docker.swarm.service.name=$NETWORK-web-main" --filter health=healthy | sort; }
preseal_retained() { local ids; ids=$(preseal_ids) || return 1; [ "$ids" = "$preseal_before" ]; }
preseal_restored() { local st; st=$(preseal_docker service inspect --format '{{.UpdateStatus.State}}' "$NETWORK-web-main") || return 1; [ "$st" = rollback_completed ]; }
preseal_audit() {
  local doc
  doc=$(curl_local --fail --header @- "http://$ip_b:7710/v1/projects/$PROJECT/environments/$ENVN/audit" < <(printf 'Authorization: Bearer %s\n' "$admin_token")) || return 1
  jq -ce '[.[] | select(.action == "handoff_start" and .outcome == "accepted") | .operation_id] | sort | unique' <<<"$doc"
}
# preseal_mismatch_detail BEFORE AFTER: both healthy ID lists, every running container's id and Status, then what can say
# why one left: the service's tasks, each BEFORE container's state and health results, and the update status. The server
# is removed right after. A health check's output can hold anything its command prints, so it is not read.
preseal_mismatch_detail() {
  local running id out svc="$NETWORK-web-main"
  # Not preseal_docker: timeout runs programs, not shell functions.
  local limited=(timeout --kill-after=1s "${D_TIMEOUT:-30}s" bash "$fixture" exec "$server_b" docker)
  running=$(complete_listing "${limited[@]}" ps --no-trunc --filter "label=com.docker.swarm.service.name=$svc" --format '{{.ID}} {{.Status}}' | sort) ||
    running='(could not list running containers)'
  printf 'healthy before:\n%s\nhealthy after:\n%s\nrunning:\n%s' "$1" "$2" "$running"
  out=$("${limited[@]}" service ps --no-trunc --format '{{.ID}} desired={{.DesiredState}} current={{.CurrentState}} error={{.Error}}' "$svc" </dev/null 2>&1) ||
    out="(could not read: exit $?) $out"
  printf '\nservice tasks:\n%s' "$out"
  for id in $1; do
    out=$("${limited[@]}" inspect --format '{{.Name}} state={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}{{with .State.Health}} health={{.Status}}{{range .Log}}{{"\n"}}  check exit={{.ExitCode}} start={{.Start}} end={{.End}}{{end}}{{end}}' "$id" </dev/null 2>&1) ||
      out="(could not read: exit $?) $out"
    printf '\n%s: %s' "$id" "$out"
  done
  out=$("${limited[@]}" service inspect --format '{{json .UpdateStatus}}' "$svc" </dev/null 2>&1) ||
    out="(could not read: exit $?) $out"
  printf '\nupdate status: %s' "$out"
}
prove_preseal_pause() {
  local fixture_bin="$private/kedgr-preseal" before_mark after_mark before_audit after_audit state ids id
  python3 - "$SRC" "$private" "$REPO/test/e2e/tests/scenario-overlays.json" <<'PY' || die "cannot prepare pre-seal overlay"
import json, sys
from pathlib import Path
src, dest, catalog = map(Path, sys.argv[1:])
replace = {}
for name, changes in json.loads(catalog.read_text())["101-migrate"].items():
    source = src / name
    text = source.read_text()
    for change in changes:
        assert text.count(change["before"]) == 1, change["before"]
        text = text.replace(change["before"], change["after"], 1)
    target = dest / source.name
    target.write_text(text)
    replace[str(source)] = str(target)
(dest / "preseal-overlay.json").write_text(json.dumps({"Replace":replace}))
PY
  (cd "$SRC" && HOME="$migrate_build_home" CGO_ENABLED=0 "$GO" build -buildvcs=false -overlay "$private/preseal-overlay.json" -o "$fixture_bin" ./cmd/kedgr) || die "cannot build pre-seal gate CLI"
  KEDGR_E2E_PRESEAL=1 BIN="$fixture_bin" migrate preseal --host "ops@$server_b" --listen "$ip_b:7710"
  [ "$code" -eq 1 ] && [ "$(stopped_at preseal)" = complete ] || die "pre-seal request gate did not stop at complete"
  step_detail preseal complete | grep -F 'fixture pre-seal gate' >/dev/null || die "pre-seal gate was not the refusal"
  state=$(handoff "$ip_b") || die "cannot read pre-seal target"
  jq -e '.phase == "arrived" and (.completed | not) and any(.apps[]; .name == "web" and .done)' <<<"$state" >/dev/null || die "target is not positively arrived, done and unsealed"
  before_mark=$(jq -cS '.apps[] | select(.name == "web") | {done,restarted,release,target}' <<<"$state") || die "cannot read web done mark"
  before_audit=$(preseal_audit) || die "cannot read pre-seal accepted starts"
  [ "$(jq length <<<"$before_audit")" -ge 2 ] || die "no positive evidence of both target app starts"
  preseal_before=$(preseal_ids) || die "cannot list healthy target containers"
  [ -n "$preseal_before" ] || die "target has no running web replica"
  for id in $preseal_before; do
    [ "$(preseal_docker inspect --format '{{.State.Running}} {{.State.Health.Status}}' "$id")" = 'true healthy' ] || die "target replica is not healthy"
  done
  pass "pre-seal target is arrived, web is done, replicas are healthy and no seal exists"
  PAUSE_DOCKER_CMD=preseal_docker pause_service_update "$NETWORK-web-main" >"$LOG/preseal-pause.out" 2>&1 || die "cannot apply scenario 114 pause procedure"
  PAUSE_DOCKER_CMD=preseal_docker wait_until_paused "$NETWORK-web-main" || die "target did not pause"
  wait_for "paused target retains only the healthy original replicas" preseal_retained || die "paused target replaced its healthy replicas"
  migrate paused-retry --host "ops@$server_b" --listen "$ip_b:7710"
  state=$(handoff "$ip_b") || die "cannot read target after retry"
  after_mark=$(jq -cS '.apps[] | select(.name == "web") | {done,restarted,release,target}' <<<"$state") || die "cannot read mark after retry"
  after_audit=$(preseal_audit) || die "cannot read accepted starts after retry"
  ids=$(preseal_ids) || die "cannot list healthy replicas after retry"
  printf '  info pre-seal retry: exit=%s completed=%s done=%s starts-before=%s starts-after=%s\n' "$code" "$(jq .completed <<<"$state")" "$(jq -r '.apps[] | select(.name == "web") | .done' <<<"$state")" "$(jq length <<<"$before_audit")" "$(jq length <<<"$after_audit")"
  [ "$code" -eq 1 ] || die "paused done image migration retry exited $code, want refusal"
  step_detail paused-retry complete | grep -Fx "agent returned HTTP 409: the app isn't ready on the new server, or its state couldn't be read; fix the cause, or remove all services of an image app or all containers of a Compose app there, keep the volumes, then run kedgr migrate again" >/dev/null || die "paused retry did not report exact refusal: $(step_detail paused-retry complete)"
  [ "$before_mark" = "$after_mark" ] || die "paused retry changed the done/restarted mark"
  [ "$ids" = "$preseal_before" ] || die "paused retry changed running container identities"$'\n'"$(preseal_mismatch_detail "$preseal_before" "$ids")"
  [ "$before_audit" = "$after_audit" ] || die "paused retry admitted a new handoff start"
  jq -e '.phase == "arrived" and (.completed | not)' <<<"$state" >/dev/null || die "paused retry sealed the target"
  pass "paused done image retry refuses: the app is not ready; marks, healthy IDs and accepted starts unchanged"
  preseal_docker service rollback --detach "$NETWORK-web-main" >"$LOG/preseal-rollback.out" 2>&1 || die "cannot restore healthy service spec"
  wait_for "target native rollback completes" preseal_restored || die "target service did not restore"
  pass "pre-seal paused service restored for migration retry"
}
