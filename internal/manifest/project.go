package manifest

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"

	"kedgr/internal/scope"

	"go.yaml.in/yaml/v3"
)

// LinkSource identifies the base manifest's project and native directory.
type LinkSource struct {
	Project string
	Dir     string
}

// DiscoverLink selects a base manifest without loading environment overlays.
func DiscoverLink(start string) (LinkSource, error) {
	root, err := filepath.Abs(start)
	if err != nil {
		return LinkSource{}, err
	}
	for _, dir := range []string{root, filepath.Join(root, ".kedgr")} {
		path := filepath.Join(dir, "kedgr.yml")
		_, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return LinkSource{}, err
		}
		var captured CapturedFile
		node, err := readYAML(path, false, &captured)
		if err != nil {
			return LinkSource{}, err
		}
		var w shapeWalk
		w.walk(node, reflect.TypeOf(Manifest{}), "", "", "")
		if problems := w.found(); len(problems) > 0 {
			return LinkSource{}, problems
		}
		i := keyIndex(node, "project")
		if i < 0 {
			return LinkSource{}, errors.New("kedgr.yml has no valid project")
		}
		project := node.Content[i+1]
		if project.Kind != yaml.ScalarNode || project.Tag != "!!str" || !scope.ValidProject(project.Value) {
			return LinkSource{}, errors.New("kedgr.yml has no valid project")
		}
		return LinkSource{Project: project.Value, Dir: dir}, nil
	}
	return LinkSource{}, fmt.Errorf("no manifest at %s or %s", filepath.Join(root, "kedgr.yml"), filepath.Join(root, ".kedgr", "kedgr.yml"))
}

// DefaultDir prefers the working directory's base manifest. Only a missing base
// permits the .kedgr fallback. Callers that have an explicit directory use it directly.
func DefaultDir() string {
	if _, err := os.Lstat("kedgr.yml"); !errors.Is(err, fs.ErrNotExist) {
		return "."
	}
	if _, err := os.Lstat(filepath.Join(".kedgr", "kedgr.yml")); err == nil || errors.Is(err, fs.ErrPermission) {
		return ".kedgr"
	}
	return "."
}

// ProjectName reads the project of dir's kedgr.yml without loading the manifest: the rest of the file may be wrong. ok is
// false when dir has no kedgr.yml. A kedgr.yml whose project is missing or invalid is an error with ok true. An overlay is
// not read: it cannot set the project (overlayMerge).
func ProjectName(dir string) (name string, ok bool, err error) {
	f, err := os.Open(filepath.Join(dir, "kedgr.yml"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", true, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return "", true, err
	}
	if len(b) > maxInput {
		return "", true, errors.New("kedgr.yml exceeds size limit")
	}
	var head struct {
		Project string `yaml:"project"`
	}
	if err := yaml.Unmarshal(b, &head); err != nil {
		return "", true, errors.New("kedgr.yml is not valid YAML")
	}
	if !scope.ValidProject(head.Project) {
		return "", true, errors.New("kedgr.yml has no valid project")
	}
	return head.Project, true, nil
}
