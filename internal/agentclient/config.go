package agentclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"kedgr/internal/fsretry"
	"kedgr/internal/realpath"
	"kedgr/internal/scope"
)

var tokenEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var hostLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// ErrUnreadable is a CLI configuration path that exists but cannot be read.
var ErrUnreadable = errors.New("cannot read config")

// ReadConfig reads the CLI configuration at path, strictly as ParseConfig does. A missing file is an empty configuration.
func ReadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Config{}, nil
	case err != nil:
		return Config{}, fmt.Errorf("%w %s", ErrUnreadable, path)
	}
	return ParseConfig(b)
}

// WriteConfig replaces the file at path with c: a temporary file in the same directory, then a rename. A new file is
// private (0600); an existing one keeps its mode.
func WriteConfig(path string, c Config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(bytes.TrimRight(data, "\n"), '\n'))
}

// Put adds or replaces the entry of one environment of one project, after checking every part. changed is false when
// the entry was already exactly that.
func (c *Config) Put(project, env string, e Environment) (changed bool, err error) {
	if !scope.ValidProject(project) {
		return false, errors.New("invalid project")
	}
	if !scope.ValidEnvironment(env) {
		return false, errors.New("invalid environment")
	}
	if err := (scope.ID{Project: project, Environment: env}).CheckLength(); err != nil {
		return false, err
	}
	if _, err := ParseAgentURL(e.URL); err != nil {
		return false, err
	}
	if !ValidTokenEnv(e.TokenEnv) {
		return false, errors.New("invalid token environment variable")
	}
	if e.Host != "" && !ValidHostLabel(e.Host) {
		return false, errors.New("invalid host label: a label is a name for the server, 1 to 63 ASCII letters and digits, '.', '_' or '-', starting with a letter or digit; it is not USER@SERVER")
	}
	for otherProject, p := range c.Projects {
		for otherEnv, other := range p.Environments {
			if (otherProject != project || otherEnv != env) && strings.EqualFold(other.TokenEnv, e.TokenEnv) {
				return false, fmt.Errorf("token environment variable %s is shared by %s/%s and %s/%s; use context add --token-env to choose a distinct variable for one entry", e.TokenEnv, project, env, otherProject, otherEnv)
			}
		}
	}
	if c.Projects == nil {
		c.Projects = map[string]Project{}
	}
	p := c.Projects[project]
	if p.Environments == nil {
		p.Environments = map[string]Environment{}
	}
	if have, ok := p.Environments[env]; ok && have == e {
		return false, nil
	}
	p.Environments[env] = e
	c.Projects[project] = p
	return true, nil
}

// Remove deletes the entry, and the project when no environment of it is left. It reports whether there was one.
func (c *Config) Remove(project, env string) bool {
	p, ok := c.Projects[project]
	if !ok {
		return false
	}
	if _, ok := p.Environments[env]; !ok {
		return false
	}
	delete(p.Environments, env)
	if len(p.Environments) == 0 {
		delete(c.Projects, project)
	} else {
		c.Projects[project] = p
	}
	return true
}

// ValidTokenEnv reports whether s can name an environment variable: ^[A-Za-z_][A-Za-z0-9_]*$.
func ValidTokenEnv(s string) bool { return tokenEnvName.MatchString(s) }

// ValidHostLabel reports whether s can be a host label.
func ValidHostLabel(s string) bool { return hostLabel.MatchString(s) }

// writeFileAtomic replaces path with data: a temporary file in the same directory, then a rename. A new file is private, 0600;
// an existing one keeps its mode. A symlink is resolved first so the rename writes the target and never replaces the link.
// The directory comes from filepath.Split so ".." is not cleaned before the system opens the path.
func writeFileAtomic(path string, data []byte) error {
	path, err := resolveAtomicPath(path)
	if err != nil {
		return err
	}
	mode := fs.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, "."+base+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()     //nolint:errcheck // The failed write, chmod, close or rename decides the result.
			_ = os.Remove(name) //nolint:errcheck // The failed operation decides the result; this removes its temporary file.
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := fsretry.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// resolveAtomicPath follows path while its last element is a symlink. It never cleans or resolves the directories in
// front of it: the system does that when it opens the path, the same way as when the file is read.
func resolveAtomicPath(path string) (string, error) {
	const maxLinks = 40
	for range maxLinks {
		info, err := os.Lstat(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return path, nil
		case err != nil:
			return "", err
		case info.Mode()&fs.ModeSymlink == 0:
			return path, nil
		}
		link, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(link) {
			path = link
			continue
		}
		if runtime.GOOS == "windows" && link != "" && (link[0] == '\\' || link[0] == '/') {
			// \x\y is rooted on the drive of the link path; filepath.IsAbs is false for those.
			path = filepath.VolumeName(path) + link
			continue
		}
		dir, _ := filepath.Split(path) // keeps its separator; Split does not clean
		if runtime.GOOS == "windows" && linkHasDotDot(link) {
			// Windows removes ".." as text when it opens a path, so match that before following links.
			eval := dir
			if eval == "" {
				eval = "."
			}
			eval = filepath.Clean(eval)
			resolved, err := filepath.EvalSymlinks(eval)
			if err != nil {
				// EvalSymlinks fails on a junction in eval. Resolving the folder another way would be wrong, because Windows
				// takes ".." from the path as written and not from the folder a junction leads to. So ask Windows for the
				// file that the whole link opens. A target that is not there keeps the first error.
				if opened, openErr := realpath.Opened(path); openErr == nil {
					return opened, nil
				}
				return "", err
			}
			dir = resolved + string(os.PathSeparator)
		}
		path = dir + link
	}
	return "", fmt.Errorf("%s has too many links", path)
}

func linkHasDotDot(link string) bool {
	for _, e := range strings.Split(filepath.ToSlash(link), "/") {
		if e == ".." {
			return true
		}
	}
	return false
}
