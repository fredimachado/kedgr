#!/bin/bash
# The picker shows linked directories and returns from fresh dashboards.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"

SECOND=$PROJECT-two
THIRD=$PROJECT-three
NOCRED=$PROJECT-nocred
for project in "$SECOND" "$THIRD"; do
  if ! add_environment "$project" "$ENVN"; then
    fail "add $project/$ENVN" "could not add the hosted environment"
    finish
  fi
done

# Deploy waits for the operation's terminal event before the next step reads its state.
out=$(env_cmd "$SECOND" "$ENVN" deploy web --version v1 2>&1); code=$?
expect_code "deploy v1 on $SECOND/$ENVN" 0 "$code" "$out"
if [ "$code" -ne 0 ]; then finish; fi

if ! sed -i 's/\["CMD", "true"\]/["CMD", "false"]/' "$(env_dir "$SECOND" "$ENVN")/kedgr.yml"; then
  fail "set the failing health check" "could not update the peer manifest"
  finish
fi
out=$(env_cmd "$SECOND" "$ENVN" deploy web --version v2 --json 2>"$LOG/fleet-deploy-v2.stderr"); code=$?
expect_code "v2 fails its rollout on $SECOND/$ENVN" 1 "$code" "$out"
if [ "$code" -ne 1 ]; then finish; fi
if ! op=$(jq -er '.id | select(test("^[0-9a-f]{32}$"))' <<<"$out"); then
  fail "read the failed deploy ID" "the deployment returned no operation ID"
  finish
fi
second_var=$(env_var "$SECOND" "$ENVN")
peer="http://$AGENT_LISTEN/v1/projects/$SECOND/environments/$ENVN"
if ! state=$(printf 'Authorization: Bearer %s\n' "${!second_var}" |
  curl_local --fail --header @- "$peer/operations/$op" |
  jq -er --arg id "$op" 'select(.id == $id and .kind == "deploy" and .app == "web") | .state'); then
  fail "read the recorded deploy outcome" "the peer did not return the deploy operation"
  finish
fi
expect_eq "the failed v2 deploy rolls back" rolled_back "$state"
if [ "$state" != rolled_back ]; then finish; fi
out=$(env_cmd "$SECOND" "$ENVN" wait web --healthy 2>&1); code=$?
expect_code "web is healthy after the rollback" 0 "$code" "$out"
if [ "$code" -ne 0 ]; then finish; fi

mkdir -p "$RUN/fleet-picker" || die "create picker configuration directory"
picker_config=$RUN/fleet-picker/config.json
if ! jq -e --arg project "$THIRD" 'del(.projects[$project])' "$RUN/admin.json" > "$picker_config"; then
  fail "prepare the picker configuration" "could not omit the remote-only context"
  finish
fi
label=$PROJECT-rack
for project in "$PROJECT" "$SECOND"; do
  if ! token_env=$(jq -er --arg p "$project" --arg e "$ENVN" '.projects[$p].environments[$e].token_env' "$picker_config") ||
     ! "$BIN" context add --project "$project" -e "$ENVN" --url "http://$AGENT_LISTEN" --token-env "$token_env" --host "$label" --config "$picker_config" >/dev/null; then
    fail "label $project/$ENVN" "could not set the shared host label"
    finish
  fi
done
nocred_var=$(env_var "$NOCRED" "$ENVN")
unset "$nocred_var"
if ! "$BIN" context add --project "$NOCRED" -e "$ENVN" --url "http://$AGENT_LISTEN" --token-env "$nocred_var" --config "$picker_config" >/dev/null 2>&1; then
  fail "configure $NOCRED/$ENVN" "could not add a context with an unset token"
  finish
fi

outcome=${state//_/ }
linked_dir=$(env_dir "$SECOND" "$ENVN") || die "read linked fixture directory"
[ -n "$linked_dir" ] || die "empty linked fixture directory"
cat > "$RUN/fleet-picker/config.links.json" <<JSON || die "write project link"
{"$SECOND": "$linked_dir"}
JSON

# Keep all configured rows and notices visible, including the full directory detail.
row_count=$(jq -er '[.projects[].environments | length] | add' "$picker_config") || die "count picker rows"
cols=160
for text in "Manifest directory: $linked_dir" "invalid project links: $RUN/fleet-picker/config.links.json"; do
  needed=$((${#text} + 4))
  if [ "$needed" -gt "$cols" ]; then cols=$needed; fi
done
if [ "$cols" -gt 240 ]; then cols=240; fi
rows=$((row_count + 20))
if [ "$rows" -lt 24 ]; then rows=24; fi
if [ "$rows" -gt 60 ]; then rows=60; fi

for links_state in linked malformed; do
first_detail=unlinked
second_detail=$linked_dir
if [ "$links_state" = malformed ]; then
  printf '{broken\n' > "$RUN/fleet-picker/config.links.json" || die "prepare malformed links"
  first_detail='link unavailable'
  second_detail='link unavailable'
fi
tui_dir=$LOG/tui-fleet-picker-$links_state
mkdir -p "$tui_dir" || die "create picker driver directory"
cat > "$tui_dir/script.json" <<JSON
[
  {"wait_text": "Choose a context", "timeout": "20s"},
  {"wait_text": "$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "Manifest directory: $first_detail", "timeout": "20s"},
  {"wait_text": "$label", "timeout": "20s"},
  {"wait_text": "$NOCRED/$ENVN", "timeout": "20s"},
  {"wait_text": "no token", "timeout": "30s"},
  {"wait_text": "● healthy", "timeout": "30s"},
  {"wait_text": "web: $outcome", "timeout": "30s"},
  {"wait_text": "$THIRD/$ENVN", "timeout": "20s"},
  {"wait_text": "not configured", "timeout": "20s"},
  {"wait_text": "add it with kedgr context add", "timeout": "20s"},
  {"wait_gone": "checking…", "timeout": "30s"},
  {"snapshot": "picker"},
  {"keys": ["/"]},
  {"wait_text": "esc apply", "timeout": "20s"},
  {"type": "$SECOND/$ENVN"},
  {"wait_text": "/$SECOND/$ENVN", "timeout": "20s"},
  {"keys": ["esc"]},
  {"wait_gone": "esc apply", "timeout": "20s"},
  {"wait_text": "$SECOND/$ENVN", "timeout": "20s"},
  {"wait_text": "Manifest directory: $second_detail", "timeout": "20s"},
  {"wait_text": "web: $outcome", "timeout": "20s"},
  {"wait_text": "● healthy", "timeout": "20s"},
  {"snapshot": "filtered"},
  {"keys": ["enter"]},
  {"wait_gone": "Choose a context", "timeout": "20s"},
  {"wait_gone": "/$SECOND/$ENVN", "timeout": "20s"},
  {"wait_text": "$SECOND/$ENVN", "timeout": "20s"},
  {"wait_text": "$SECOND-$ENVN-web-main", "timeout": "30s"},
  {"snapshot": "dashboard"},
  {"keys": ["?"]},
  {"wait_text": "contexts", "timeout": "20s"},
  {"wait_text": "shift+tab", "timeout": "20s"},
  {"snapshot": "help"},
  {"keys": ["?"]},
  {"wait_gone": "shift+tab", "timeout": "20s"},
  {"keys": ["3"]},
  {"wait_text": "CPU", "timeout": "30s"},
  {"keys": ["c"]},
  {"wait_text": "Choose a context", "timeout": "20s"},
  {"wait_text": "$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "$SECOND/$ENVN", "timeout": "20s"},
  {"wait_text": "Manifest directory: $first_detail", "timeout": "20s"},
  {"wait_text": "no token", "timeout": "30s"},
  {"wait_text": "web: $outcome", "timeout": "30s"},
  {"wait_gone": "checking…", "timeout": "30s"},
  {"snapshot": "returned"},
  {"keys": ["/"]},
  {"wait_text": "esc apply", "timeout": "20s"},
  {"type": "$PROJECT/$ENVN"},
  {"wait_text": "/$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "Manifest directory: $first_detail", "timeout": "20s"},
  {"keys": ["enter"]},
  {"wait_gone": "Choose a context", "timeout": "20s"},
  {"wait_gone": "/$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "No managed apps deployed yet.", "timeout": "30s"},
  {"snapshot": "switched"},
  {"keys": ["c"]},
  {"wait_text": "Choose a context", "timeout": "20s"},
  {"keys": ["q"]},
  {"expect_exit": 0}
]
JSON
if [ "$links_state" = malformed ]; then
  jq --arg notice "invalid project links: $RUN/fleet-picker/config.links.json" \
    '.[0:1] + [{wait_text: $notice, timeout: "20s"}] + .[1:]' "$tui_dir/script.json" > "$tui_dir/with-notice.json" || die "add links notice wait"
  mv "$tui_dir/with-notice.json" "$tui_dir/script.json" || die "save links notice wait"
fi
out=$("$TUI_BIN" --command "\"$BIN\" ui --config \"$picker_config\"" --env KEDGR_ENV= --size "${cols}x${rows}" \
  --script "$tui_dir/script.json" --out "$tui_dir/out" --timeout 180s --redact-env KEDGR_ADMIN_TOKEN \
  --redact-env "$second_var" --redact-env "$(env_var "$THIRD" "$ENVN")" 2>&1); code=$?
expect_code "picker opens the filtered dashboard" 0 "$code" "$out"
if [ "$code" -ne 0 ]; then finish; fi

screen=$(cat "$tui_dir"/out/*picker*.txt 2>/dev/null)
for pair in "$PROJECT/$ENVN" "$SECOND/$ENVN" "$NOCRED/$ENVN" "$THIRD/$ENVN"; do
  expect_eq "picker shows $pair exactly once ($links_state)" 1 "$(grep -Fc -- "$pair" <<<"$screen")"
done
for text in 'no token' '● healthy' "web: $outcome" 'add it with kedgr context add'; do
  expect_eq "picker shows $text exactly once ($links_state)" 1 "$(grep -Fc -- "$text" <<<"$screen")"
done
if awk -v pair="$SECOND/$ENVN" -v outcome="web: $outcome" '
  index($0, pair) && index($0, "● healthy") && index($0, outcome) { found = 1 }
  END { exit !found }
' <<<"$screen"; then
  pass "the peer row shows healthy web and its rollback"
else
  fail "the peer row shows healthy web and its rollback" "missing health or outcome on $SECOND/$ENVN"
fi
if awk -v label="$label" -v first="$PROJECT/$ENVN" -v second="$SECOND/$ENVN" '
  index($0, label) { labels++ }
  index($0, label) && index($0, first) { first_line = NR }
  index($0, second) { second_line = NR }
  END { exit !(labels == 1 && first_line && second_line == first_line + 1) }
' <<<"$screen"; then
  pass "the two rows are adjacent under one host label"
else
  fail "the two rows are adjacent under one host label" "expected $PROJECT/$ENVN then $SECOND/$ENVN under $label"
fi
expect_contains "the configured row with an unset token shows no token" "$(grep -F -- "$NOCRED/$ENVN" <<<"$screen")" "no token"
expect_contains "picker explains remote setup" "$screen" "add it with kedgr context add"
expect_eq "picker shows one directory detail ($links_state)" 1 "$(grep -Fc 'Manifest directory:' <<<"$screen")"
expect_contains "first project directory ($links_state)" "$screen" "Manifest directory: $first_detail"
if [ "$links_state" = malformed ]; then
  expect_eq "picker shows one safe links notice" 1 "$(grep -Fc 'invalid project links:' <<<"$screen")"
fi
screen=$(cat "$tui_dir"/out/*filtered*.txt 2>/dev/null)
expect_eq "filtered picker shows one directory detail ($links_state)" 1 "$(grep -Fc 'Manifest directory:' <<<"$screen")"
expect_contains "filtered picker directory ($links_state)" "$screen" "Manifest directory: $second_detail"
if awk -v pair="$SECOND/$ENVN" -v outcome="web: $outcome" '
  index($0, pair) && index($0, "● healthy") && index($0, outcome) { found++ }
  END { exit !(found == 1) }
' <<<"$screen"; then
  pass "filtered peer keeps health and rollback ($links_state)"
else
  fail "filtered peer keeps health and rollback ($links_state)" "expected one healthy peer row with its outcome"
fi
screen=$(cat "$tui_dir"/out/*dashboard*.txt 2>/dev/null)
expect_contains "dashboard names the second pair" "$screen" "$SECOND/$ENVN"
screen=$(cat "$tui_dir"/out/*help*.txt 2>/dev/null) || die "read dashboard help"
if grep -Eq 'c +contexts' <<<"$screen"; then
  pass "dashboard help shows the context key ($links_state)"
else
  fail "dashboard help shows the context key ($links_state)" "missing c contexts"
fi
screen=$(cat "$tui_dir"/out/*returned*.txt 2>/dev/null) || die "read returned picker"
for pair in "$PROJECT/$ENVN" "$SECOND/$ENVN" "$NOCRED/$ENVN"; do
  expect_eq "returned picker shows $pair once ($links_state)" 1 "$(grep -Fc -- "$pair" <<<"$screen")"
done
expect_contains "returned picker resets the filter ($links_state)" "$screen" "Manifest directory: $first_detail"
screen=$(cat "$tui_dir"/out/*switched*.txt 2>/dev/null) || die "read switched dashboard"
expect_contains "switched dashboard names the first pair ($links_state)" "$screen" "$PROJECT/$ENVN"
expect_contains "switched dashboard has its own inventory ($links_state)" "$screen" "No managed apps deployed yet."
expect_eq "switched dashboard has no old pair ($links_state)" 0 "$(grep -Fc -- "$SECOND/$ENVN" <<<"$screen")"
done

# An explicit startup selection also returns to the complete picker. Restore valid links first.
cat > "$RUN/fleet-picker/config.links.json" <<JSON || die "restore project link"
{"$SECOND": "$linked_dir"}
JSON
for ending in dismiss interrupt; do
  tui_dir=$LOG/tui-fleet-direct-$ending
  mkdir -p "$tui_dir" || die "create direct driver directory"
  cat > "$tui_dir/script.json" <<JSON || die "write direct driver script"
[
  {"wait_text": "$SECOND/$ENVN", "timeout": "20s"},
  {"wait_text": "$SECOND-$ENVN-web-main", "timeout": "30s"},
  {"keys": ["c"]},
  {"wait_text": "Choose a context", "timeout": "20s"},
  {"wait_text": "$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "$SECOND/$ENVN", "timeout": "20s"},
  {"wait_text": "Manifest directory: unlinked", "timeout": "20s"},
  {"wait_gone": "checking…", "timeout": "30s"},
  {"snapshot": "direct"},
  {"keys": ["/"]},
  {"wait_text": "esc apply", "timeout": "20s"},
  {"type": "$PROJECT/$ENVN"},
  {"wait_text": "/$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "Manifest directory: unlinked", "timeout": "20s"},
  {"keys": ["enter"]},
  {"wait_gone": "Choose a context", "timeout": "20s"},
  {"wait_gone": "/$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "$PROJECT/$ENVN", "timeout": "20s"},
  {"wait_text": "No managed apps deployed yet.", "timeout": "30s"},
  {"snapshot": "fresh"},
  {"keys": ["c"]},
  {"wait_text": "Choose a context", "timeout": "20s"},
  {"keys": ["q"]},
  {"expect_exit": 0}
]
JSON
  if [ "$ending" = interrupt ]; then
    jq '.[0:9] + [{keys: ["ctrl+c"]}, {expect_exit: 130}]' "$tui_dir/script.json" > "$tui_dir/interrupt.json" || die "write interruption script"
    mv "$tui_dir/interrupt.json" "$tui_dir/script.json" || die "save interruption script"
  fi
  out=$("$TUI_BIN" --command "\"$BIN\" ui -e \"$ENVN\" --project \"$SECOND\" --config \"$picker_config\"" \
    --env KEDGR_ENV= --size "${cols}x${rows}" --script "$tui_dir/script.json" --out "$tui_dir/out" \
    --timeout 120s --redact-env KEDGR_ADMIN_TOKEN --redact-env "$second_var" \
    --redact-env "$(env_var "$THIRD" "$ENVN")" 2>&1); code=$?
  expect_code "direct dashboard returns and $ending exits correctly" 0 "$code" "$out"
  if [ "$code" -ne 0 ]; then finish; fi
  screen=$(cat "$tui_dir"/out/*direct*.txt 2>/dev/null) || die "read direct picker"
  for pair in "$PROJECT/$ENVN" "$SECOND/$ENVN"; do
    expect_eq "direct return shows $pair once ($ending)" 1 "$(grep -Fc -- "$pair" <<<"$screen")"
  done
  if [ "$ending" = dismiss ]; then
    screen=$(cat "$tui_dir"/out/*fresh*.txt 2>/dev/null) || die "read direct switched dashboard"
    expect_contains "direct switch opens the other pair" "$screen" "$PROJECT/$ENVN"
    expect_contains "direct switch resets the inventory" "$screen" "No managed apps deployed yet."
  fi
done

finish
