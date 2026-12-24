package setup

import (
	"context"
	"errors"
	"slices"
	"strings"

	"kedgr/internal/scope"
)

func projectDir(project string) string { return dataDir + "/environments/" + project }

// environmentDirs lists the managed parents from deepest to shallowest, through the project directory.
func environmentDirs(id scope.ID, stateDir, keyFile string) []string {
	project := projectDir(id.Project)
	if !pathContains(project, stateDir) || !pathContains(project, keyFile) {
		return nil
	}
	var dirs []string
	for _, dir := range managedParents(stateDir, keyFile) {
		if pathContains(project, dir) {
			dirs = append(dirs, dir)
		}
	}
	slices.SortStableFunc(dirs, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
	return dirs
}

var errRemoveEnvironmentDirsCleanup = errors.New("could not remove the environment's empty directories: run kedgr migrate --cleanup again")
var errRemoveEnvironmentDirsRetire = errors.New("could not remove the environment's empty directories: retry kedgr setup --remove --purge --retire-agent")
var errRemoveEnvironmentDirsPurge = errors.New("could not remove the environment's empty directories: retry kedgr setup --remove --purge")

// removeEnvironmentDirsFailure names the retry for the command that owns this removal.
func removeEnvironmentDirsFailure(s *Session) error {
	if s.decommission != nil && s.decommission.Kind == HostedCopy {
		return errRemoveEnvironmentDirsRetire
	}
	if s.removal != nil {
		if _, cleanup := s.removal.Origin.(cleanupRemoval); cleanup {
			return errRemoveEnvironmentDirsCleanup
		}
	}
	if _, cleanup := s.origin.(cleanupRemoval); cleanup {
		return errRemoveEnvironmentDirsCleanup
	}
	return errRemoveEnvironmentDirsPurge
}

func removeEnvironmentDirsStep(ctx context.Context, s *Session) (string, string, error) {
	if err := cleanupReady(s); err != nil {
		return "", "", err
	}
	rec := s.removal
	dirs := environmentDirs(rec.ID, rec.StateDir, rec.KeyFile)
	if len(dirs) == 0 {
		return StatusSkipped, "the state and key are outside " + projectDir(rec.ID.Project), nil
	}
	if s.DryRun {
		return StatusWouldChange, "would remove " + strings.Join(dirs, " and ") + " if empty", nil
	}
	quoted := make([]string, len(dirs))
	for i, dir := range dirs {
		quoted[i] = shellQuote(dir)
	}
	// rmdir only removes an empty directory, so this step needs no decommission recheck.
	// A mount point or a directory that gains an entry can stay without blocking finish.
	script := "# remove environment directories\nset -eu\nfor dir in " + strings.Join(quoted, " ") + "; do\n" + `
  if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -d "$dir" ]; }; then printf 'busy\n'
  elif [ ! -e "$dir" ]; then printf 'absent\n'
  elif [ "$(realpath -e -- "$dir" 2>/dev/null)" != "$dir" ]; then printf 'busy\n'
  elif ! entries=$(ls -Ab -- "$dir" 2>/dev/null); then printf 'busy\n'
  elif [ -n "$entries" ]; then printf 'kept\n'
  elif rmdir -- "$dir" 2>/dev/null; then printf 'removed\n'
  else printf 'busy\n'; fi
done
`
	out, err := runCleanupScript(ctx, s.R, script)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return "", "", err
	}
	fail := removeEnvironmentDirsFailure(s)
	results := strings.Split(out, "\n")
	if err != nil || len(results) != len(dirs) {
		return "", "", fail
	}

	var removed, kept []string
	for i, result := range results {
		dir := dirs[i]
		switch result {
		case "absent":
		case "removed":
			removed = append(removed, dir)
		case "kept":
			kept = append(kept, "kept "+dir+" because it is not empty")
		case "busy":
			kept = append(kept, "kept "+dir+" because it could not be removed")
		default:
			return "", "", fail
		}
	}
	if len(removed) > 0 {
		detail := "removed " + strings.Join(removed, " and ")
		return StatusChanged, strings.Join(append([]string{detail}, kept...), "; "), nil
	}
	if len(kept) > 0 {
		return StatusOK, strings.Join(kept, "; "), nil
	}
	return StatusOK, "the environment's directories are already gone", nil
}
