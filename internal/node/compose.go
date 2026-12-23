package node

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"kedgr/internal/dockername"
	"kedgr/internal/engine"
	"kedgr/internal/fsretry"
	"kedgr/internal/logctx"
	"kedgr/internal/nodeproto"
	"kedgr/internal/strictjson"
)

// maxComposeBody bounds a ComposeRequest's body: its files in base64, and room for the names and the rest.
const maxComposeBody = nodeproto.MaxComposeBytes/3*4 + 1<<20

// composeLocks holds one mutex per Compose project, so one request at a time works in a project's directories.
type composeLocks struct {
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func (l *composeLocks) lock(project string) func() {
	l.mu.Lock()
	if l.locks == nil {
		l.locks = map[string]*sync.Mutex{}
	}
	m := l.locks[project]
	if m == nil {
		m = &sync.Mutex{}
		l.locks[project] = m
	}
	l.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// composeRequest is a decoded, checked ComposeRequest.
type composeRequest struct {
	nodeproto.ComposeRequest
	command engine.ComposeCommand
}

// decodeCompose reads and checks a ComposeRequest. Every invalid body is false, and nothing is written for it.
func decodeCompose(body io.Reader) (composeRequest, bool) {
	b, err := io.ReadAll(io.LimitReader(body, maxComposeBody+1))
	if err != nil || len(b) > maxComposeBody {
		return composeRequest{}, false
	}
	var req composeRequest
	if strictjson.Unmarshal(b, &req.ComposeRequest) != nil || !engine.ValidComposeProject(req.Project) {
		return composeRequest{}, false
	}
	// The decoded command cannot tell an absent field from its zero value; the body can.
	var present struct {
		Command map[string]json.RawMessage `json:"command"`
	}
	if json.Unmarshal(b, &present) != nil || !commandFieldsAllowed(present.Command) {
		return composeRequest{}, false
	}
	command, ok := engine.CommandOfWire(req.Command)
	if !ok {
		return composeRequest{}, false
	}
	req.command = command
	_, down := command.(engine.ComposeDown)
	if req.NoFiles != (len(req.Files) == 0) || req.NoFiles && (!down || len(req.Extra) > 0) {
		return composeRequest{}, false
	}
	// An install commits only the files it keeps; override files would leave with the run (4d review r3 F14).
	if _, install := command.(engine.ComposeInstall); install && len(req.Extra) > 0 {
		return composeRequest{}, false
	}
	size := len(req.DockerConfig)
	for _, files := range [][]nodeproto.ComposeFile{req.Files, req.Extra} {
		seen := map[string]bool{}
		for _, f := range files {
			if !nodeproto.ValidComposeFileName(f.Name) || seen[f.Name] {
				return composeRequest{}, false
			}
			seen[f.Name] = true
			size += len(f.Data)
		}
	}
	if len(req.Files)+len(req.Extra) > nodeproto.MaxComposeFiles || size > nodeproto.MaxComposeBytes {
		return composeRequest{}, false
	}
	return req, true
}

// commandFields are the fields a command of each kind may carry. Any other field is refused when it is present, even with
// its zero value, such as "volumes":false on a ps (4d).
var commandFields = map[string][]string{
	nodeproto.ComposeKindConfig:  {"kind"},
	nodeproto.ComposeKindHash:    {"kind", "services"},
	nodeproto.ComposeKindUp:      {"kind", "mode", "services"},
	nodeproto.ComposeKindRestart: {"kind"},
	nodeproto.ComposeKindPS:      {"kind"},
	nodeproto.ComposeKindDown:    {"kind", "volumes", "forget"},
	nodeproto.ComposeKindInstall: {"kind"},
}

// commandFieldsAllowed reports whether every field present in command, a ComposeCommand's JSON object, is one its kind
// takes. An unknown kind is left to CommandOfWire.
func commandFieldsAllowed(command map[string]json.RawMessage) bool {
	var kind string
	if json.Unmarshal(command["kind"], &kind) != nil {
		return false
	}
	allowed, ok := commandFields[kind]
	if !ok {
		return true
	}
	for field := range command {
		if !slices.Contains(allowed, field) {
			return false
		}
	}
	return true
}

// compose runs one Compose command for a project in the node's Compose root, laid out as the comment on runCompose says
// (plan 4d). config and hash never make the project's directory; an up that exits 0 commits it, which makes the project
// Kedgr's on this node. The request's context bounds the run. Nothing of the request's files reaches a log.
func (n *node) compose(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeCompose(r.Body)
	if !ok {
		refuse(w, r, http.StatusBadRequest, nodeproto.FaultBody)
		return
	}
	if len(n.composer.Command) == 0 {
		refuse(w, r, http.StatusServiceUnavailable, nodeproto.FaultCompose)
		return
	}
	// The whole configured command must run, not only its first word: docker without its Compose plugin is found on the
	// path, and its failures would otherwise come back as Compose results after the node wrote the project's files.
	// version runs with HOME at the Compose root, so only system-wide plugins count, as for every run.
	if _, err := exec.LookPath(n.composer.Command[0]); err != nil {
		refuse(w, r, http.StatusServiceUnavailable, nodeproto.FaultCompose)
		return
	}
	if _, err := n.composer.Version(r.Context(), n.composeRoot); err != nil {
		refuse(w, r, http.StatusServiceUnavailable, nodeproto.FaultCompose)
		return
	}
	defer n.composeLocks.lock(req.Project)()
	result, err := n.runCompose(r.Context(), req)
	switch {
	case errors.Is(err, errComposeRun):
		refuse(w, r, http.StatusServiceUnavailable, nodeproto.FaultCompose)
		return
	case errors.Is(err, errComposeEntry):
		logctx.From(r.Context(), nil).Warn("node refuses a Compose project entry that is not a directory")
		w.WriteHeader(http.StatusInternalServerError)
		return
	case err != nil:
		logctx.From(r.Context(), nil).Warn("node cannot write a Compose project's files")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, result)
	logAnswer(r, http.StatusOK)
}

var (
	// errComposeRun is a Compose CLI the node could not run, or a run its request's context ended.
	errComposeRun = errors.New("node: compose could not run")
	// errComposeEntry is a project's entry under the Compose root that is not a directory, such as a symlink.
	errComposeEntry = errors.New("node: compose project entry is not a directory")
)

// projectDirs are the Compose root's entries for one project.
type projectDirs struct{ project, stage, run, next, prev, trash, volumes string }

func dirsOf(root, project string) projectDirs {
	p := filepath.Join(root, project)
	return projectDirs{project: p, stage: p + ".stage", run: p + ".run", next: p + ".next", prev: p + ".prev", trash: p + ".trash", volumes: p + ".volumes"}
}

// The Compose root's entries, for a project P (plan 4d):
//
//   - P is the project's directory. It is committed when it holds the regular file nodeproto.ComposeCommitMarker, which
//     the node writes, through a rename, only after Compose up exits 0 in it (or an install's validation passes). Only a
//     committed P makes P's objects Kedgr's on this node (scope.go) or lets a restart, a ps or a down run in it; the
//     directory's name and presence alone say nothing. A P without the marker is a candidate an up has not finished.
//     A symlink or any other entry at P is refused before anything runs, and an Lstat error other than not-exist is a
//     fault, never taken for absence.
//   - P.stage holds one request's files when it runs outside P: a config, a hash, or a down without P. It is removed when
//     that request ends, on success and on failure.
//   - P.run holds one run's override files (extra/) and registry auth (auth/). It is removed when the run ends; its
//     removal is set up before the first write, so a write that fails partway leaves nothing.
//   - P.next holds an up's files until they become the candidate P, and P.prev holds the committed P they replace until
//     the candidate commits. A failed up removes the candidate and puts P.prev back; a failed first up, which has none,
//     leaves no P. At commit P.prev is renamed to P.trash, which is only ever removed: a removal cut short can never be
//     taken for a project. A down --volumes or a forget down that exits 0 renames P to P.trash the same way.
//
// Before any request for P, and for every project before the node serves, recover puts P back in one of two states,
// committed or absent: it removes P.stage, P.run, P.next and P.trash; a committed P makes P.prev stale, and it is
// removed; otherwise the candidate P is removed and P.prev, committed, becomes P again. Without a committed P.prev, a P that
// holds files Kedgr did not write, or cannot be listed, stays instead: it is still no project of Kedgr's, and an up refuses
// it. Every directory is mode 0700 and every file mode 0600.
//
// runCompose recovers req's project, prepares its directories and runs it. An error is a file the node could not write
// or remove, errComposeEntry, or errComposeRun.
func (n *node) runCompose(ctx context.Context, req composeRequest) (result nodeproto.ComposeResult, err error) {
	if err := os.MkdirAll(n.composeRoot, 0700); err != nil {
		return nodeproto.ComposeResult{}, err
	}
	d := dirsOf(n.composeRoot, req.Project)
	if err := recoverProject(d); err != nil {
		return nodeproto.ComposeResult{}, err
	}
	deployed, err := committed(d.project)
	if err != nil {
		return nodeproto.ComposeResult{}, err
	}
	defer removeTransient(d.stage, &err)
	defer removeTransient(d.run, &err)
	dir := d.project
	switch req.command.(type) {
	case engine.ComposeConfig, engine.ComposeHash:
		if err := writeDir(d.stage, req.Files); err != nil {
			return nodeproto.ComposeResult{}, err
		}
		dir = d.stage
	case engine.ComposeUp, engine.ComposeInstall:
		return n.up(ctx, req, d, deployed)
	case engine.ComposeRestart, engine.ComposePS:
		if !deployed {
			return nodeproto.ComposeResult{Exit: 1, Stderr: []byte(nodeproto.ComposeNotDeployed)}, nil
		}
	case engine.ComposeDown:
		// A down runs in the deployed project's directory. Without it, the request's files, or none, are staged.
		if !deployed || req.NoFiles {
			if err := writeDir(d.stage, req.Files); err != nil {
				return nodeproto.ComposeResult{}, err
			}
			dir = d.stage
		}
	}
	result, err = n.run(ctx, req, d, dir)
	if err != nil || result.Exit != 0 {
		return result, err
	}
	if down, ok := req.command.(engine.ComposeDown); ok {
		switch {
		case down.Volumes:
			remaining, err := n.composeProjectVolumes(ctx, req.Project)
			if err != nil {
				return nodeproto.ComposeResult{}, err
			}
			if len(remaining) > 0 {
				// Volumes survived down --volumes: keep project and retained-volume ownership until absence is confirmed.
				break
			}
			if deployed {
				// The project and its volumes are gone, so it is no longer Kedgr's here, and its files and
				// .env do not outlive it. The rename ends its ownership at once; a removal cut short leaves only P.trash.
				if err := fsretry.Rename(d.project, d.trash); err != nil {
					return nodeproto.ComposeResult{}, err
				}
				if err := fsretry.RemoveAll(d.trash); err != nil {
					return nodeproto.ComposeResult{}, err
				}
			}
			if err := removeIfExists(d.volumes); err != nil {
				return nodeproto.ComposeResult{}, err
			}
		case down.Forget && deployed:
			// Removing an app without --volumes deletes .env and the project directory while keeping its Compose volumes.
			// Record those exact local volumes before removing P so a later redeploy can still inspect and mount them.
			kept, err := n.composeProjectVolumes(ctx, req.Project)
			if err != nil {
				return nodeproto.ComposeResult{}, err
			}
			if err := writeRetainedVolumes(d.volumes, kept); err != nil {
				return nodeproto.ComposeResult{}, err
			}
			if err := fsretry.Rename(d.project, d.trash); err != nil {
				return nodeproto.ComposeResult{}, err
			}
			if err := fsretry.RemoveAll(d.trash); err != nil {
				return nodeproto.ComposeResult{}, err
			}
		}
	}
	return result, nil
}

// up installs req's files as the candidate P and runs Compose up there; an install runs ComposeValidate there instead, which
// starts nothing. The candidate commits when that run exits 0; any other ending removes it and puts P.prev back, or, for
// a first up, leaves no directory. A P that holds files Kedgr did not write is refused before any of it.
func (n *node) up(ctx context.Context, req composeRequest, d projectDirs, deployed bool) (result nodeproto.ComposeResult, err error) {
	foreign, err := engine.ForeignComposeFiles(d.project)
	switch {
	case err != nil:
		return nodeproto.ComposeResult{Exit: 1, Stderr: []byte(nodeproto.ComposeDirUnread)}, nil
	case foreign:
		return nodeproto.ComposeResult{Exit: 1, Stderr: []byte(nodeproto.ComposeForeignFiles)}, nil
	}
	defer removeTransient(d.next, &err)
	if err := writeDir(d.next, req.Files); err != nil {
		return nodeproto.ComposeResult{}, err
	}
	if deployed {
		if err := fsretry.Rename(d.project, d.prev); err != nil {
			return nodeproto.ComposeResult{}, err
		}
	}
	if err := fsretry.Rename(d.next, d.project); err != nil {
		return nodeproto.ComposeResult{}, errors.Join(err, restore(d, deployed))
	}
	if _, install := req.command.(engine.ComposeInstall); install {
		// An install commits only a project Compose accepts by itself, its env files resolved, which starts nothing: a
		// restart must find a project there (4d review r2 F14, r3 F14).
		check := req
		check.command = engine.ComposeValidate{}
		result, err = n.run(ctx, check, d, d.project)
		result.Stdout = nil
	} else {
		result, err = n.run(ctx, req, d, d.project)
	}
	if err == nil && result.Exit == 0 {
		err = commit(d.project)
	}
	if err != nil || result.Exit != 0 {
		if rerr := restore(d, deployed); rerr != nil {
			return nodeproto.ComposeResult{}, rerr
		}
		return result, err
	}
	// The candidate is committed: the directory it replaced and any retained-volumes record are only ever removed now.
	if err := removeIfExists(d.volumes); err != nil {
		return nodeproto.ComposeResult{}, err
	}
	if deployed {
		if err := fsretry.Rename(d.prev, d.trash); err != nil {
			return nodeproto.ComposeResult{}, err
		}
		if err := fsretry.RemoveAll(d.trash); err != nil {
			return nodeproto.ComposeResult{}, err
		}
	}
	return result, nil
}

// restore undoes an up that did not commit: the candidate directory goes, and P.prev, when the up replaced one, is the
// project's directory again.
func restore(d projectDirs, deployed bool) error {
	if err := fsretry.RemoveAll(d.project); err != nil {
		return err
	}
	if !deployed {
		return nil
	}
	return fsretry.Rename(d.prev, d.project)
}

// run runs req in dir, with its override files and registry auth written to P.run for this run alone.
func (n *node) run(ctx context.Context, req composeRequest, d projectDirs, dir string) (nodeproto.ComposeResult, error) {
	run := engine.ComposeRun{Project: req.Project, Dir: dir, Command: req.command, NoFiles: req.NoFiles}
	if len(req.Extra) > 0 || len(req.DockerConfig) > 0 {
		if err := writeDir(d.run, nil); err != nil {
			return nodeproto.ComposeResult{}, err
		}
	}
	if len(req.Extra) > 0 {
		extra := filepath.Join(d.run, "extra")
		if err := writeDir(extra, req.Extra); err != nil {
			return nodeproto.ComposeResult{}, err
		}
		for _, f := range req.Extra {
			run.Files = append(run.Files, filepath.Join(extra, filepath.FromSlash(f.Name)))
		}
	}
	if len(req.DockerConfig) > 0 {
		auth := filepath.Join(d.run, "auth")
		if err := writeDir(auth, []nodeproto.ComposeFile{{Name: "config.json", Data: req.DockerConfig}}); err != nil {
			return nodeproto.ComposeResult{}, err
		}
		run.DockerConfig = auth
	}
	stdout, stderr, err := n.composer.Run(ctx, run)
	var exit *engine.ComposeExitError
	switch {
	case errors.As(err, &exit):
		return nodeproto.ComposeResult{Exit: exit.Code, Stdout: stdout, Stderr: stderr}, nil
	case err != nil:
		return nodeproto.ComposeResult{}, errComposeRun
	}
	return nodeproto.ComposeResult{Stdout: stdout, Stderr: stderr}, nil
}

// commit marks p, a candidate whose Compose run exited 0, as committed: the marker is written and synced under another
// name, then renamed into place, so p holds either no marker or a whole one.
func commit(p string) error {
	tmp := filepath.Join(p, nodeproto.ComposeCommitMarker+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString("committed\n"); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	return fsretry.Rename(tmp, filepath.Join(p, nodeproto.ComposeCommitMarker))
}

// committed reports whether p, a project's entry under the Compose root, is a committed project's directory: a real
// directory holding the commit marker as a regular file. An entry that is not a directory, a symlink included, is
// errComposeEntry; an Lstat error other than not-exist is returned.
func committed(p string) (bool, error) {
	info, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	case !info.IsDir():
		return false, errComposeEntry
	}
	marker, err := os.Lstat(filepath.Join(p, nodeproto.ComposeCommitMarker))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	}
	return marker.Mode().IsRegular(), nil
}

// recoverProject puts the project of d back in one of its two settled states, committed or absent, or leaves an uncommitted
// P that holds files Kedgr did not write, as the comment on runCompose says. Run again after a recovery cut short, it ends
// in the same state.
func recoverProject(d projectDirs) error {
	for _, dir := range []string{d.stage, d.run, d.next, d.trash} {
		if err := fsretry.RemoveAll(dir); err != nil {
			return err
		}
	}
	if err := removeIfExists(d.volumes + ".tmp"); err != nil {
		return err
	}
	ok, err := committed(d.project)
	if err != nil {
		return err
	}
	if ok {
		if err := removeIfExists(d.volumes); err != nil {
			return err
		}
		return fsretry.RemoveAll(d.prev)
	}
	prev, err := committed(d.prev)
	if err != nil && !errors.Is(err, errComposeEntry) {
		return err
	}
	if !prev {
		if err := fsretry.RemoveAll(d.prev); err != nil {
			return err
		}
		// One that cannot be listed may hold anything, so it stays too, and an up refuses it.
		if foreign, err := engine.ForeignComposeFiles(d.project); err != nil || foreign {
			return nil
		}
	}
	if err := fsretry.RemoveAll(d.project); err != nil || !prev {
		return err
	}
	return fsretry.Rename(d.prev, d.project)
}

// removeTransient removes dir, a directory of one request, and reports a failure in *err when nothing else failed.
func removeTransient(dir string, err *error) {
	if rerr := fsretry.RemoveAll(dir); rerr != nil && *err == nil {
		*err = rerr
	}
}

// errComposeSweep is a Compose root the node could not recover at start. The node does not serve then: ownership must
// never come from a directory recovery did not settle.
var errComposeSweep = errors.New("node cannot recover its Compose root")

// sweepComposeRoot recovers every project with an entry in root, as the comment on runCompose says, before the node
// serves. A project whose entry is not a directory is left as it is: every request for it is refused, and it is no
// project of Kedgr's. When that entry blocks putting a committed P.prev back, the sweep fails instead, with both kept:
// the project's last good files must not stay out of reach while the node serves (4d review r3 F13). Entries of no
// project stay.
func sweepComposeRoot(root string) error {
	// A root that is not there yet has nothing to recover; anything else at root that is not a directory is a fault, which
	// a directory read on some systems would report as absence.
	info, err := os.Lstat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return errors.Join(errComposeSweep, err)
	case !info.IsDir():
		return errComposeSweep
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return errors.Join(errComposeSweep, err)
	}
	projects := map[string]bool{}
	for _, e := range entries {
		project, suffix, _ := strings.Cut(e.Name(), ".")
		switch suffix {
		case "", "stage", "run", "next", "prev", "trash", "volumes", "volumes.tmp":
			if engine.ValidComposeProject(project) {
				projects[project] = true
			}
		}
	}
	var errs []error
	for _, project := range slices.Sorted(maps.Keys(projects)) {
		d := dirsOf(root, project)
		err := recoverProject(d)
		if errors.Is(err, errComposeEntry) {
			if prev, perr := committed(d.prev); perr != nil || !prev {
				continue
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(append([]error{errComposeSweep}, errs...)...)
	}
	return nil
}

// writeDir makes dir afresh, mode 0700, and writes files into it, each mode 0600 under directories of mode 0700.
func writeDir(dir string, files []nodeproto.ComposeFile) error {
	if err := fsretry.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			return err
		}
		if err := os.WriteFile(p, f.Data, 0600); err != nil {
			return err
		}
	}
	return nil
}

// composeProjectVolumes lists the local Docker volumes currently carrying com.docker.compose.project=project. Any
// Docker failure or warning refuses to drop the project directory so kept volumes never lose ownership silently.
func (n *node) composeProjectVolumes(ctx context.Context, project string) ([]string, error) {
	filters, err := json.Marshal(map[string][]string{"label": {composeProjectLabel + "=" + project}})
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := n.inspect(ctx, "/v1.44/volumes?filters="+url.QueryEscape(string(filters)), &raw); err != nil {
		return nil, err
	}
	volsRaw, ok := raw["Volumes"]
	if !ok {
		return nil, errInspect
	}
	if warnRaw, ok := raw["Warnings"]; ok {
		var warnings []string
		if err := json.Unmarshal(warnRaw, &warnings); err != nil || len(warnings) > 0 {
			return nil, errInspect
		}
	}
	var volumes []*struct {
		Name          string
		Labels        map[string]string
		ClusterVolume json.RawMessage
	}
	if err := json.Unmarshal(volsRaw, &volumes); err != nil {
		return nil, errInspect
	}
	seen := map[string]bool{}
	for _, v := range volumes {
		if v == nil || !dockername.Valid(v.Name) || v.Labels[composeProjectLabel] != project {
			return nil, errInspect
		}
		cluster := len(v.ClusterVolume) > 0 && string(v.ClusterVolume) != "null"
		if cluster {
			continue
		}
		seen[v.Name] = true
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

// writeRetainedVolumes atomically records the sorted volume names retained by a forget-down, or removes the record
// when none exist. A non-regular existing path (such as a symlink) is refused with errComposeEntry.
func writeRetainedVolumes(path string, names []string) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errComposeEntry
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(names) == 0 {
		return removeIfExists(path)
	}
	data, err := json.Marshal(names)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	return fsretry.Rename(tmp, path)
}

// retainedVolume reports whether path is a regular retained-volumes file that lists name.
func retainedVolume(path, name string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCreateBody {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var names []string
	if json.Unmarshal(data, &names) != nil {
		return false
	}
	return slices.Contains(names, name)
}

func removeIfExists(path string) error {
	err := fsretry.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
