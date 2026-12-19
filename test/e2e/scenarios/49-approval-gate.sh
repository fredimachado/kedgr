#!/bin/bash
# 49-approval-gate checks protected changes and strict bodies.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
. "$RUN/digests.env"

URL="http://$AGENT_LISTEN/v1/projects/$PROJECT/environments/$ENVN"
INVALID='{"code":"bad_request","message":"invalid request"}'

# call TOKEN METHOD PATH [BODY]: one request, without a body when BODY is not given. Prints the HTTP status; the answer is
# in $RUN/gate.body.
call() {
  local token=$1 method=$2 path=$3
  if [ $# -ge 4 ]; then
    curl_local -o "$RUN/gate.body" -w '%{http_code}' -X "$method" -H "Authorization: Bearer $token" \
      -H 'Content-Type: application/json' --data-binary "$4" "$URL/$path"
  else
    curl_local -o "$RUN/gate.body" -w '%{http_code}' -X "$method" -H "Authorization: Bearer $token" "$URL/$path"
  fi
}
answer() { tr -d '\n' < "$RUN/gate.body"; }
admin_get() { curl_local -H "Authorization: Bearer $KEDGR_ADMIN_TOKEN" "$URL/$1"; }

# pending_ids: the ids of the pending approvals, one per line, sorted.
pending_ids() {
  local status
  status=$(curl_local -o "$RUN/pending.body" -w '%{http_code}' -H "Authorization: Bearer $KEDGR_ADMIN_TOKEN" "$URL/approvals?status=pending") || return 1
  [ "$status" = 200 ] || return 1
  jq -e 'type == "array" and all(.[]; type == "object" and (.id | type == "string"))' "$RUN/pending.body" >/dev/null || return 1
  jq -r '.[] | "\"id\":" + (.id | tojson)' "$RUN/pending.body" | tr -d '\r' | sort
}
# clear_pending: rejects every pending approval, so the next part starts with none.
clear_pending() {
  local id pending
  if ! pending=$(pending_ids); then
    fail "clear pending approvals" "cannot read pending approvals"
    return 1
  fi
  for id in $(printf '%s\n' "$pending" | sed 's/"id":"\(.*\)"/\1/'); do
    adm reject "$id" -m "scenario cleanup" >/dev/null 2>&1 || true
  done
}

lock_json() { adm lock status --json 2>/dev/null; }
# lock_op: the operation that holds the deploy lock, or nothing.
lock_op() { lock_json | sed -n 's/^ *"operation_id": "\(.*\)".*/\1/p'; }
lock_free() { lock_json | grep >/dev/null '"locked": false'; }
# wait_until WHAT COMMAND...: runs COMMAND twice a second for a minute, until it succeeds.
wait_until() {
  local what=$1 i
  shift
  for i in $(seq 1 120); do
    "$@" && return 0
    sleep 0.5
  done
  fail "$what" "did not happen in time"
  return 1
}
have_op() { [ -n "$(lock_op)" ]; }
oneoff_running() { [ -n "$(d ps -q --filter label=kedgr.environment=$ENVN --filter label=kedgr.oneoff="$1" --filter status=running)" ]; }

# Part 1. Null bodies must not carry out a change, and must answer 400 invalid request.
make_ciadmin || { fail "make an agent admin token" "token create failed"; finish; }

{ echo "protected: true"; base_manifest; } | write_manifest
out=$(adm deploy web --version "$WEB_V2_DIGEST" --manifest-dir "$MAN" 2>&1); code=$?
expect_code "protect the environment with a digest deploy" 0 "$code" "$out"
[ "$code" = 0 ] || finish

# 1.1 POST lock/release null while a person holds the lock.
out=$(adm lock acquire -m "held by a person" 2>&1); code=$?
expect_code "a person acquires the lock" 0 "$code" "$out"
before=$(pending_ids) || before='<unavailable>'
status=$(call "$KEDGR_CIADMIN_TOKEN" POST lock/release null)
expect_contains "1.1 the lock is still held" "$(admin_get lock)" '"locked":true'
expect_eq "1.1 lock/release null is refused" 400 "$status"
expect_eq "1.1 lock/release null answers invalid request" "$INVALID" "$(answer)"
if after=$(pending_ids); then expect_eq "1.1 lock/release null adds no approval" "$before" "$after"; else fail "1.1 lock/release null adds no approval" "cannot read pending approvals"; fi

adm lock release >/dev/null || { echo "could not release the lock" >&2; exit 1; }
expect_contains "the lock is free before 1.2" "$(admin_get lock)" '"locked":false'

# 1.2 POST lock/acquire null while the lock is free.
before=$(pending_ids) || before='<unavailable>'
status=$(call "$KEDGR_CIADMIN_TOKEN" POST lock/acquire null)
expect_eq "1.2 lock/acquire null is refused" 400 "$status"
expect_eq "1.2 lock/acquire null answers invalid request" "$INVALID" "$(answer)"
expect_contains "1.2 the lock stays free" "$(admin_get lock)" '"locked":false'
if after=$(pending_ids); then expect_eq "1.2 lock/acquire null adds no approval" "$before" "$after"; else fail "1.2 lock/acquire null adds no approval" "cannot read pending approvals"; fi

# 1.4 POST secrets null.
before=$(pending_ids) || before='<unavailable>'
status=$(call "$KEDGR_CIADMIN_TOKEN" POST secrets null)
expect_eq "1.4 POST secrets null is refused" 400 "$status"
expect_eq "1.4 POST secrets null answers invalid request" "$INVALID" "$(answer)"
if after=$(pending_ids); then expect_eq "1.4 POST secrets null adds no approval" "$before" "$after"; else fail "1.4 POST secrets null adds no approval" "cannot read pending approvals"; fi

# 1.3 DELETE secrets/GATE_KEEP null.
out=$(printf v1 | adm secret set GATE_KEEP 2>&1); code=$?
expect_code "an admin stores GATE_KEEP" 0 "$code" "$out"
expect_contains "GATE_KEEP is listed before" "$(admin_get secrets)" 'GATE_KEEP'
before=$(pending_ids) || before='<unavailable>'
status=$(call "$KEDGR_CIADMIN_TOKEN" DELETE secrets/GATE_KEEP null)
expect_contains "1.3 GATE_KEEP is still there" "$(admin_get secrets)" 'GATE_KEEP'
expect_eq "1.3 secret delete null is refused" 400 "$status"
expect_eq "1.3 secret delete null answers invalid request" "$INVALID" "$(answer)"
if after=$(pending_ids); then expect_eq "1.3 secret delete null adds no approval" "$before" "$after"; else fail "1.3 secret delete null adds no approval" "cannot read pending approvals"; fi

clear_pending

# Part 2. An agent's cancel with no body is held; a null body is refused. Approving carries the cancel out.
{
  echo "protected: true"
  cat <<YML
project: $PROJECT
apps:
  web:
    kind: image
    image: $REG/e2e/web
    deploy:
      deploy_timeout: 300s
    hooks:
      pre_deploy:
        - run: ["sleep", "60"]
    roles:
      main:
        health:
          test: ["CMD", "true"]
          interval: 2s
          timeout: 2s
          start_period: 1s
          retries: 3
YML
} | write_manifest

adm deploy web --version "$WEB_V1_DIGEST" --manifest-dir "$MAN" > "$LOG/gate-deploy.out" 2>&1 &
pid=$!
if ! wait_until "the deploy to hold the lock" have_op; then
  adm cancel "$(lock_op)" >/dev/null 2>&1 || true
  wait "$pid" || true
else
  id=$(lock_op)
  # Cancel only after the pre-deploy command runs: earlier, the deploy can end recovery_required and hold the lock.
  if ! wait_until "the pre-deploy command to run" oneoff_running pre_hook; then
    adm cancel "$id" >/dev/null 2>&1 || true
    wait "$pid" || true
  else
    # 2.1 POST operations/<id>/cancel with no body. The hold is proved by lock_op and the audit, not by the 202 alone.
    status=$(call "$KEDGR_CIADMIN_TOKEN" POST "operations/$id/cancel")
    expect_eq "2.1 the deploy still runs" "$id" "$(lock_op)"
    expect_not_contains "2.1 nothing cancelled it" "$(adm audit 2>&1)" "cancel:$id"
    expect_eq "2.1 cancel with no body is held" 202 "$status"
    held=$(answer | sed -n 's/.*"approval_id":"\([^"]*\)".*/\1/p')
    expect_contains "2.1 the held answer names an approval" "$(answer)" '"approval_id":"'

    # 2.2 POST operations/<id>/cancel null.
    before=$(pending_ids) || before='<unavailable>'
    status=$(call "$KEDGR_CIADMIN_TOKEN" POST "operations/$id/cancel" null)
    expect_eq "2.2 cancel null is refused" 400 "$status"
    expect_eq "2.2 cancel null answers invalid request" "$INVALID" "$(answer)"
    expect_eq "2.2 the deploy still runs after null" "$id" "$(lock_op)"
    if after=$(pending_ids); then expect_eq "2.2 cancel null adds no approval" "$before" "$after"; else fail "2.2 cancel null adds no approval" "cannot read pending approvals"; fi

    # 2.3 Approve the held cancel from 2.1. On an earlier failure, cancel as admin so wait never sits out the 60 s hook.
    out=$(adm approve "$held" 2>&1); code=$?
    expect_code "2.3 approve the held cancel" 0 "$code" "$out"
    if [ "$code" != 0 ]; then
      adm cancel "$id" >/dev/null 2>&1 || true
    fi
    wait "$pid"; wcode=$?
    if [ "$code" = 0 ]; then
      expect_code "2.3 the approved cancel ends the deploy" 1 "$wcode" "$(cat "$LOG/gate-deploy.out")"
      expect_contains "2.3 the deploy names who cancelled" "$(cat "$LOG/gate-deploy.out")" "cancelled by ci-admin (approved by admin)"
      if lock_free; then pass "2.3 the lock is free after the approved cancel"; else fail "2.3 the lock is free after the approved cancel" "$(lock_json)"; fi
    fi
  fi
fi

clear_pending
# Part 3. A command sent twice under different spellings is refused for every token.
{ echo "protected: true"; base_manifest; } | write_manifest
before_audit=$(adm audit 2>&1)
ambig='{"app":"web","command":["true"],"Command":["sh","-c","echo gate-ambiguous"],"request_id":"gate-1"}'
before=$(pending_ids) || before='<unavailable>'
status=$(call "$KEDGR_CIADMIN_TOKEN" POST run "$ambig")
expect_eq "3.1 ambiguous run is refused" 400 "$status"
expect_eq "3.1 ambiguous run answers invalid request" "$INVALID" "$(answer)"
if after=$(pending_ids); then expect_eq "3.1 ambiguous run adds no approval" "$before" "$after"; else fail "3.1 ambiguous run adds no approval" "cannot read pending approvals"; fi

ambig2='{"app":"web","command":["true"],"Command":["sh","-c","echo gate-ambiguous"],"request_id":"gate-2"}'
status=$(call "$KEDGR_ADMIN_TOKEN" POST run "$ambig2")
expect_eq "3.2 person's ambiguous run is refused" 400 "$status"
expect_eq "3.2 person's ambiguous run answers invalid request" "$INVALID" "$(answer)"
expect_eq "3.2 person's ambiguous run leaves the audit unchanged" "$before_audit" "$(adm audit 2>&1)"

clear_pending
finish
