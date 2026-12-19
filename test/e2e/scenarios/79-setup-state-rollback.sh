#!/bin/bash
# Fail after SQLite migrations commit, then check the previous agent and its state.
set -euo pipefail
. "$(dirname "$0")/../lib.sh"
. "$REPO/test/e2e/setup-v080-fixture.sh"
umask 077

build_dir=$(mktemp -d "$RUN/state-rollback-build.XXXXXXXX")
trap 'rm -rf -- "$build_dir"' EXIT
schema_query="$build_dir/schema-query"
agent_config=/etc/kedgr/agent.json
agent_bin=/usr/local/bin/kedgr
second="$PROJECT-two"

# Read the committed schema even when the database is in WAL mode.
cat > "$build_dir/query.inc" <<'GO'
func fixtureSchema(path string) (int, error) {
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var v int
	err = db.QueryRow("PRAGMA user_version").Scan(&v)
	return v, err
}
GO
cat > "$build_dir/schema-query.go" <<'GO'
package main

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"

	_ "modernc.org/sqlite"
)

func main() {
	v, err := fixtureSchema(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "fixture cannot read schema")
		os.Exit(1)
	}
	fmt.Println(v)
}
GO
cat "$build_dir/query.inc" >> "$build_dir/schema-query.go"

build_candidate() {
  local schema=$1
  python3 - "$SRC" "$build_dir" "$schema" "$REPO/test/e2e/tests/scenario-overlays.json" <<'PY'
import json
from pathlib import Path
import sys

src, build = map(Path, sys.argv[1:3])
schema = sys.argv[3]
changes_by_source = json.loads(Path(sys.argv[4]).read_text(encoding="utf-8"))["79-setup-state-rollback"]
replace = {}
for name, changes in changes_by_source.items():
    source = src / name
    text = source.read_text(encoding="utf-8")
    for change in changes:
        before = change["before"]
        after = change["after"].replace("@SCHEMA@", schema)
        assert text.count(before) == 1, before
        text = text.replace(before, after, 1)
    if name == "internal/cli/cli.go":
        text += (build / "query.inc").read_text(encoding="utf-8")
    patched = build / (Path(name).stem + "-current.go")
    patched.write_text(text, encoding="utf-8")
    replace[str(source)] = str(patched)
(build / "overlay-current.json").write_text(json.dumps({"Replace": replace}), encoding="utf-8")
PY
  (cd "$SRC" && CGO_ENABLED=0 "$GO" build -buildvcs=false -overlay "$build_dir/overlay-current.json" \
    -ldflags "-X kedgr/internal/version.Version=v0.9.0" -o "$build_dir/candidate-current" ./cmd/kedgr)
}

# Build before handing HOME to the disposable SSH fixture.
(cd "$SRC" && CGO_ENABLED=0 "$GO" build -buildvcs=false -o "$schema_query" "$build_dir/schema-query.go")
current_schema=$(sed -nE 's/^[[:space:]]*([0-9]+):.*/\1/p' "$SRC/internal/state/schema.go" | tail -n1)
next_schema=$((current_schema+1))
build_candidate "$next_schema"

check_rollback() {
  local db_first db_second digest rc marker names secret
  local candidate="$build_dir/candidate-current"
  private=$(mktemp -d "/dev/shm/kedgr-state-rollback-current.XXXXXXXX")
  trap 'build_dir=; cleanup' EXIT
  start_setup_fixture
  cfg="$private/cli.json"
  manifest="$private/manifest"

  label="current: install both hosted pairs and store distinct secrets"
  for project in "$PROJECT" "$second"; do
    install_setup_pair "$BIN" "$private/install-$project.json"
    secret=$(secret_name "$project")
    printf '%s\n' "before-upgrade-$project" | cli "$BIN" secret set "$secret" \
      > "$private/secret-$project.log" 2>&1 || die "secret set failed"
  done
  inside cat "$agent_config" > "$private/original.json"
  digest=$(inside sha256sum "$agent_bin")
  db_first=$(db_path "$PROJECT")
  db_second=$(db_path "$second")
  check test "$db_first" != "$db_second"
  inside install -d /etc/systemd/system/kedgr.service.d
  printf '[Service]\nRestartPreventExitStatus=79\n' |
    inside tee /etc/systemd/system/kedgr.service.d/fixture.conf >/dev/null
  inside systemctl daemon-reload
  inside sh -c 'cat > "$1" && chmod 0755 "$1"' sh /usr/local/bin/schema-query < "$schema_query"
  check test "$(inside setpriv --reuid=kedgr --regid=kedgr --clear-groups /usr/local/bin/schema-query "$db_first")" = "$current_schema"
  check test "$(inside setpriv --reuid=kedgr --regid=kedgr --clear-groups /usr/local/bin/schema-query "$db_second")" = "$current_schema"
  pass "$label"

  label="current: candidate commits schema $next_schema and exits before listening"
  project=$PROJECT
  rc=0
  setup_binary=$candidate setup_pair "$BIN" "$private/upgrade.json" --new-token || rc=$?
  check test "$rc" -eq 1
  check jq -e 'any(.steps[]; .step == "service" and .status == "failed")' "$private/upgrade.json"
  marker=$(inside journalctl -u kedgr --no-pager -o cat | grep -F "state-rollback cluster=$next_schema") || die "candidate migration marker missing"
  check test "$(wc -l <<< "$marker")" -eq 1
  for project in "$PROJECT" "$second"; do
    check grep -Fq " $project/$ENVN=$next_schema" <<< "$marker"
  done
  pass "$label"

  label="current: previous binary, config and state are restored"
  check test "$(inside sha256sum "$agent_bin")" = "$digest"
  inside cat "$agent_config" | cmp -s "$private/original.json" - || die "configuration differs"
  expect_eq "current: first store schema" "$current_schema" "$(inside setpriv --reuid=kedgr --regid=kedgr --clear-groups /usr/local/bin/schema-query "$db_first")"
  expect_eq "current: second store schema" "$current_schema" "$(inside setpriv --reuid=kedgr --regid=kedgr --clear-groups /usr/local/bin/schema-query "$db_second")"
  expect_eq "current: previous agent answers health" 200 "$(curl_local -o /dev/null -w '%{http_code}' "http://$ip:7710/healthz")"
  for project in "$PROJECT" "$second"; do
    if cli "$BIN" agent-info --json > "$private/info.json" 2> "$private/info.stderr"; then
      pass "current: original credential for $project/$ENVN"
    else
      fail "current: original credential for $project/$ENVN" "agent-info failed"
    fi
    if names=$(cli "$BIN" secret list 2> "$private/list.stderr"); then
      expect_eq "current: secret inventory for $project/$ENVN" "$(secret_name "$project")" "$(sed -n 's/^name: //p' <<< "$names")"
    else
      fail "current: secret inventory for $project/$ENVN" "secret list failed"
    fi
  done
  [ "$E2E_FAILS" -eq 0 ]
}

secret_name() {
  if [ "$1" = "$PROJECT" ]; then printf 'BEFORE_FIRST'; else printf 'BEFORE_SECOND'; fi
}

db_path() {
  jq -er --arg p "$1" --arg e "$ENVN" \
    '.environments[] | select(.project == $p and .environment == $e) | .state_dir + "/state.db"' "$private/original.json"
}

# The subshell owns the fixture and its teardown.
set +e
(set -e; check_rollback)
current_result=$?
set -e
if [ "$current_result" -ne 0 ]; then fail "current-schema rollback" "phase failed"; fi
finish
