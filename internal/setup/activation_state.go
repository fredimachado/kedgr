package setup

import (
	"fmt"
	"strings"

	"kedgr/internal/agent"
)

func previousStateDirs(f *agent.File) []string {
	if f == nil {
		return nil
	}
	dirs := make([]string, 0, len(f.Environments)+1)
	if f.Cluster.StateDir != "" {
		dirs = append(dirs, f.Cluster.StateDir)
	}
	for _, h := range f.Environments {
		dirs = append(dirs, h.StateDir)
	}
	return dirs
}

func (s Staged) prepareProbeInSwap() bool {
	return s.Binary && len(s.PreviousStateDirs) != 0
}

// State paths are interpreted from /, the system service's working directory.
const stateDirectory = `
case "$1" in /*) dir=$1;; *) dir=/$1;; esac
[ ! -L "$dir" ] || exit 1
`

const stageStateFiles = `
stage=$(mktemp -d '.state-setup.XXXXXX') || exit 1
trap 'rm -f -- "$stage/state.db" "$stage/state.db-wal" "$stage/manifest"; rmdir -- "$stage"' EXIT
stage_file() {
  [ -f "$1" ] && [ ! -L "$1" ] && cp -- "$1" "$stage/$2" && chmod 0600 "$stage/$2"
}
`

// Publish the manifest last so it describes a complete capture. Keep one
// even for an absent database so the guard can undo candidate-created state.
const captureState = stateDirectory + `
state_absent() {
  detail=$(LC_ALL=C stat -- "$1" 2>&1) && return 1
  case "$detail" in
    *": No such file or directory") return 0;;
  esac
  printf '%s\n' "$detail" >&2
  return 1
}
umask 077
if ! cd "$dir" 2>/dev/null; then
  state_absent "$dir" && mkdir -p -- "$dir" && cd "$dir" || exit 1
fi
[ -x "." ] || exit 1
` + stageStateFiles + `
if [ ! -e "state.db" ] && [ ! -L "state.db" ]; then
  state_absent "state.db" && state_absent "state.db-wal" || exit 1
  rm -f -- "state.db.prev" "state.db-wal.prev" || exit 1
  captured=absent
else
  stage_file "state.db" "state.db" || exit 1
  if [ -e "state.db-wal" ] || [ -L "state.db-wal" ]; then
    stage_file "state.db-wal" "state.db-wal" || exit 1
    mv -fT -- "$stage/state.db-wal" "state.db-wal.prev" || exit 1
    captured=db+wal
  else
    state_absent "state.db-wal" && rm -f -- "state.db-wal.prev" || exit 1
    captured=db
  fi
  mv -fT -- "$stage/state.db" "state.db.prev" || exit 1
fi
printf '%s\n' "$captured" > "$stage/manifest" && chmod 0600 "$stage/manifest" &&
  mv -fT -- "$stage/manifest" "state.db.prev.manifest"
`

const restoreState = stateDirectory + `
cd "$dir" || exit 1
[ -f "state.db.prev.manifest" ] && [ ! -L "state.db.prev.manifest" ] || exit 1
captured=$(cat -- "state.db.prev.manifest") || exit 1
case "$captured" in
  absent)
    rm -f -- "state.db" "state.db-wal" "state.db-shm" "state.db-journal"
    exit "$?";;
  db|db+wal) ;;
  *) exit 1;;
esac
umask 077
` + stageStateFiles + `
stage_file "state.db.prev" "state.db" || exit 1
if [ "$captured" = db+wal ]; then
  stage_file "state.db-wal.prev" "state.db-wal" || exit 1
fi
rm -f -- "state.db-wal" "state.db-shm" "state.db-journal" || exit 1
mv -fT -- "$stage/state.db" "state.db" || exit 1
if [ "$captured" = db+wal ]; then mv -fT -- "$stage/state.db-wal" "state.db-wal" || exit 1; fi
`

func stateWork(dirs []string, script, failure string) string {
	var s strings.Builder
	s.WriteString("for state_dir in")
	for _, dir := range dirs {
		s.WriteString(" " + shellQuote(dir))
	}
	s.WriteString("; do\n  " + probeAsAgent + "'/bin/sh' -c " + shellQuote(script) + ` sh "$state_dir" || { ` + failure + "; }\ndone\n")
	return s.String()
}

// A successful arm hands recovery to the guard. Until then, the installed
// binary and configuration can still start the previous service. A signal
// turns off the next one, which would end the exit trap before it starts the
// service.
func swapPreparationScript(staged Staged) string {
	backupFailed := fmt.Sprintf("echo '%s'; exit %d", backupFailedMarker, swapBackupFailed)
	probeFailed := fmt.Sprintf("echo '%s'; exit %d", probeFailedMarker, swapProbeFailed)
	return `if [ "$prev_bin" = yes ]; then
  restart_previous() {
    if ! systemctl start kedgr >/dev/null 2>&1; then
      echo 'could not start the previous agent' >&2
    fi
  }
  trap restart_previous EXIT
  trap 'trap "" HUP INT TERM; exit 1' HUP INT TERM
  systemctl stop kedgr >/dev/null 2>&1 || { echo 'could not stop the previous agent' >&2; ` + backupFailed + `; }
` + stateWork(staged.PreviousStateDirs, captureState, backupFailed) + `fi
(
` + prepareProbeScript(staged) + `) || { ` + probeFailed + "; }\n"
}
