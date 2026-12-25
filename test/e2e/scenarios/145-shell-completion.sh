#!/bin/bash
# 145-shell-completion loads the built CLI's bash script in a clean bash, completes through readline, and checks that
# completion reads no manifest and runs no typed word.
set -uo pipefail
. "$(dirname "$0")/../lib.sh"
die() { fail "$1" "${2:-}"; finish; }

work=$(mktemp -d "$RUN/completion.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/home" || exit 1
ln -s "$BIN" "$work/bin/kedgr" || exit 1
printf 'broken: [\n' >"$work/kedgr.yml" || exit 1
: >"$work/only-file.txt" || exit 1
cat >"$work/rc.sh" <<'RC'
eval "$(kedgr completion bash)"
eval "real$(declare -f _kedgr_complete)"
_kedgr_complete() {
  real_kedgr_complete "$@"
  printf '%s\n' "${COMPREPLY[*]-}" >>replies
}
RC

# complete_line LINE types LINE and Tab, keeps the completed line as a comment, and leaves it in $typed and the candidates
# in $reply. setsid keeps the interactive shell away from this terminal.
complete_line() {
  local out
  : >"$work/replies" && : >"$work/typed" || return 1
  out=$(cd "$work" && printf '%s\t\001#\nhistory 2 >>typed\nexit 0\n' "$1" |
    env -i PATH="$work/bin:/usr/bin:/bin" HOME="$work/home" TERM=dumb KEDGR_CONFIG="$work/missing.json" \
      setsid -w bash --noprofile --rcfile rc.sh -i 2>&1) || { printf '%s\n' "$out"; return 1; }
  reply=$(cat "$work/replies") || return 1
  typed=$(grep '  #' "$work/typed") || return 1
  typed=${typed#*  #}
}

complete_line 'kedgr de' || die "complete a command" "bash did not run"
expect_eq "commands are offered" "deploy describe destroy" "$reply"
complete_line 'kedgr secret ' || die "complete a subcommand" "bash did not run"
expect_eq "subcommands are offered" "delete generate import list rm set" "$reply"
complete_line 'kedgr setup --listen 10.0.0.1:7710 --lo' || die "complete a flag" "bash did not run"
expect_eq "a flag is completed after a value bash splits" "kedgr setup --listen 10.0.0.1:7710 --local " "$typed"
complete_line 'kedgr deploy --config onl' || die "complete a value" "bash did not run"
expect_eq "a value completes as a file name" "kedgr deploy --config only-file.txt " "$typed"
complete_line 'kedgr deploy -e "$(>ran1)" --dr' || die "complete after a substitution" "bash did not run"
expect_eq "a flag is completed after a substitution" 'kedgr deploy -e "$(>ran1)" --dry-run ' "$typed"
# bash 5.2 calls no program's completion on a line with a backtick, so only what ran is checked for this one.
complete_line 'kedgr deploy -e "`>ran2`" --dr' || die "complete after a backtick" "bash did not run"
ran=$(cd "$work" && ls) || die "list the directory" "ls failed"
expect_not_contains "no typed word ran" "$ran" "ran1"
expect_not_contains "no typed backtick ran" "$ran" "ran2"
finish
