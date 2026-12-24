package agentclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"kedgr/internal/api"
	"kedgr/internal/gitcheck"
	"kedgr/internal/manifest"
	"kedgr/internal/realpath"
)

// UsageError is a deploy request that the caller got wrong, as opposed to a manifest or file that cannot be used.
type UsageError string

func (e UsageError) Error() string { return string(e) }

// The usage errors of CheckDeployVersion. Each caller words them for its own users (flags for the CLI, fields for MCP).
var (
	ErrVersionRequired   = UsageError("an image app needs a version")
	ErrVersionNotAllowed = UsageError("a compose app takes no version")
)

// CheckManifestProject refuses a deploy whose manifest is for a different project than the target. The text is the same for
// the CLI and for MCP, so a mismatch is refused before any request in both.
func CheckManifestProject(dir, have, want string) error {
	if have == want {
		return nil
	}
	return fmt.Errorf("the manifest in %s is for project %s, not %s", dir, have, want)
}

// CheckDeployVersion refuses a deploy of an image app without a version (unless it keeps the version it runs, req.KeepVersion,
// which the agent resolves), of a Compose app with one, and of an image that the manifest does not allow for the app.
func CheckDeployVersion(m *manifest.Manifest, req *api.DeployRequest) error {
	if m.Apps[req.App].Kind == "compose" {
		if req.Version != "" {
			return ErrVersionNotAllowed
		}
		return nil
	}
	if req.Version == "" {
		if req.KeepVersion {
			// The agent resolves the version from the app's applied release.
			return nil
		}
		return ErrVersionRequired
	}
	_, err := m.CheckImageDeploy(req.App, req.Version, false)
	return err
}

// inspectDeployFiles permits a deterministic checkout switch during status in tests.
var inspectDeployFiles = gitcheck.Inspect

// PrepareCapturedDeployFiles gives each request the manifest that was loaded, the Compose file of its app, the commit (HEAD
// unless the request names one) and whether any of those files has local changes. A request without an app carries the manifest
// alone. It compares the bytes the requests carry with HEAD, because git status does not show every edit.
//
// before must be captured before loaded is read, and loaded must be the result of manifest.LoadDetailed for dir and env. A
// checkout that is another one by the end refuses the requests. Discard them on error.
func PrepareCapturedDeployFiles(ctx context.Context, dir, env string, loaded *manifest.Loaded, reqs []*api.DeployRequest, before gitcheck.Identity) (gitcheck.Checkout, error) {
	if loaded == nil || loaded.Manifest == nil {
		return gitcheck.Checkout{}, errors.New("captured manifest unavailable")
	}
	names := manifest.Files(env)
	files := make([]gitcheck.CapturedFile, 0, len(names)+len(reqs))
	for _, name := range names {
		f, ok := loaded.Files[name]
		if !ok {
			return gitcheck.Checkout{}, errors.New("captured manifest unavailable")
		}
		files = append(files, gitcheck.CapturedFile{Path: name, Present: f.Present, Bytes: f.Bytes})
	}
	composeFiles := make(map[*api.DeployRequest]string)
	for _, req := range reqs {
		req.Manifest = *loaded.Manifest
		if app := loaded.Manifest.Apps[req.App]; app.Kind == "compose" {
			file, err := ReadComposeFile(dir, app.File)
			if err != nil {
				return gitcheck.Checkout{}, err
			}
			req.ComposeFile = file
			name := path.Clean(filepath.ToSlash(manifest.FilePath(app.File)))
			composeFiles[req] = name
			names = append(names, name)
			files = append(files, gitcheck.CapturedFile{Path: name, Present: true, Bytes: []byte(file)})
		}
	}
	co, err := inspectDeployFiles(ctx, dir, names)
	if err != nil {
		return co, err
	}
	if co.InWorkTree && co.Head != "" {
		changed, err := gitcheck.CompareCaptured(ctx, dir, co.Head, files)
		if err != nil {
			return co, err
		}
		co.Changed = append(co.Changed, changed...)
		slices.Sort(co.Changed)
		co.Changed = slices.Compact(co.Changed)
	}
	after, err := gitcheck.Capture(ctx, dir)
	if err != nil {
		return co, err
	}
	if !before.Same(after) || co.InWorkTree != before.InWorkTree || co.Head != before.Head {
		return co, errors.New("checkout changed while reading deploy files; run the command again")
	}
	for _, req := range reqs {
		if req.Commit == "" {
			req.Commit = co.Head
		}
		req.Modified = slices.ContainsFunc(co.Changed, func(name string) bool {
			return name == composeFiles[req] || slices.Contains(manifest.Files(env), name)
		})
	}
	return co, nil
}

// ReadComposeFile reads the Compose file of a Compose app from the manifest directory. The file must resolve to a regular
// file inside that directory, and no larger than the Compose file limit.
func ReadComposeFile(dir, file string) (string, error) {
	outside := errors.New("compose file must be inside the manifest directory")
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", outside
	}
	// root stays as given: below a junction, a link with ".." leads elsewhere from the folder the junction leads to.
	path := filepath.Join(root, manifest.FilePath(file))
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", outside
	}
	resolved, err := realpath.Resolve(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", errors.New("compose file not found")
	}
	if err != nil || !below(resolved, root) {
		return "", outside
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("compose file unavailable")
	}
	if info.Size() > manifest.MaxComposeFile {
		return "", errors.New("compose file exceeds 512 KiB")
	}
	f, err := os.Open(resolved)
	if err != nil {
		return "", errors.New("compose file unavailable")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, manifest.MaxComposeFile+1))
	if err != nil || manifest.CheckComposeFile(b) != nil {
		return "", manifest.ErrComposeFile
	}
	return string(b), nil
}

// below reports whether file, a path with no links left in it, is in the folder dir or in a folder of it. It asks which
// folders these are and does not compare their names: one folder can be named in several ways, and filepath.Rel takes the
// names of some two folders for one.
func below(file, dir string) bool {
	want, err := os.Stat(dir)
	if err != nil {
		return false
	}
	for parent := filepath.Dir(file); ; parent = filepath.Dir(parent) {
		info, err := os.Stat(parent)
		if err != nil {
			return false
		}
		if os.SameFile(want, info) {
			return true
		}
		if parent == filepath.Dir(parent) {
			return false
		}
	}
}
