// Package keycopy stores private, immutable local copies of state keys.
package keycopy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"kedgr/internal/scope"
	"kedgr/internal/state"
)

// ErrMoved means the checked key folder no longer names the published copy.
var ErrMoved = errors.New("the key folder changed while the copy was written")

// ErrNotPrivate means a folder of the copy is open to others, is a link or is no folder. Save then wrote no key.
var ErrNotPrivate = errors.New("is not a private folder of yours")

// Test hooks are set only by tests that do not run concurrently.
var afterPin func()
var afterVerifyKedgr func()
var beforeCleanup func()
var syncDir = syncDirectory
var publish = linkFile

type staging struct {
	parent, dir *os.File
	name, outer string
	outerInfo   os.FileInfo
}

// FileName names a copy without exposing its key.
func FileName(id scope.ID, keyID string) string {
	return "kedgr." + id.Project + "." + id.Environment + "." + keyID + ".key"
}

// ParseFileName reads what FileName writes and refuses every other name.
func ParseFileName(name string) (id scope.ID, keyID string, ok bool) {
	parts := strings.Split(name, ".")
	if len(parts) != 5 || parts[0] != "kedgr" || parts[4] != "key" {
		return scope.ID{}, "", false
	}
	id, keyID = scope.ID{Project: parts[1], Environment: parts[2]}, parts[3]
	if !scope.ValidProject(id.Project) || !scope.ValidEnvironment(id.Environment) ||
		len(keyID) != 16 || strings.Trim(keyID, "0123456789abcdef") != "" {
		return scope.ID{}, "", false
	}
	return id, keyID, true
}

// Present checks only the named copy, without reading it or creating directories.
func Present(home string, id scope.ID, keyID string) (bool, error) {
	path := appendComponent(appendComponent(appendComponent(home, ".kedgr"), "keys"), FileName(id, keyID))
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

func cannotWrite(path string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fmt.Errorf("cannot write the key copy in %s: %w", path, err)
}
func notPrivate(path string) error { return fmt.Errorf("%s %w", path, ErrNotPrivate) }
func notUsable(path string) error {
	return fmt.Errorf("%s is there and is not a private file of yours", path)
}
func occupied(path string) error { return fmt.Errorf("%s is there and is not this key", path) }

// Keep the home prefix intact: cleaning it can change symlink/.. resolution.
func appendComponent(path, name string) string {
	if os.IsPathSeparator(path[len(path)-1]) {
		return path + name
	}
	return path + string(os.PathSeparator) + name
}

// nameOf checks the input of a copy below home and names its file.
func nameOf(home string, id scope.ID, key []byte) (string, error) {
	if !filepath.IsAbs(home) || !scope.ValidProject(id.Project) || !scope.ValidEnvironment(id.Environment) || len(key) != 32 {
		return "", errors.New("invalid key copy input")
	}
	keyID, err := state.KeyIDOfBytes(key)
	if err != nil {
		return "", err
	}
	return FileName(id, keyID), nil
}

// Kept reports the path of an existing copy of key whose own folder and file are private.
// Unlike Save it accepts a .kedgr folder that is not private, and it only reads.
func Kept(home string, id scope.ID, key []byte) (path string, ok bool) {
	name, err := nameOf(home, id, key)
	if err != nil {
		return "", false
	}
	h, err := os.Open(home)
	if err != nil {
		return "", false
	}
	defer h.Close()
	b, err := openDir(h, ".kedgr")
	if err != nil {
		return "", false
	}
	defer b.Close()
	k, err := openDir(b, "keys")
	if err != nil {
		return "", false
	}
	defer k.Close()
	if checkPrivate(k, true) != nil {
		return "", false
	}
	folder := appendComponent(appendComponent(home, ".kedgr"), "keys")
	f, err := readCopy(k, folder, name, key)
	if err != nil {
		return "", false
	}
	defer f.Close()
	return appendComponent(folder, name), true
}

// Save stores key below home without replacing existing copies.
func Save(home string, id scope.ID, key []byte) (string, bool, error) {
	name, err := nameOf(home, id, key)
	if err != nil {
		return "", false, err
	}
	h, err := os.Open(home)
	if err != nil {
		return "", false, cannotWrite(home, err)
	}
	defer h.Close()
	bp := appendComponent(home, ".kedgr")
	b, err := childDir(h, ".kedgr", bp, home)
	if err != nil {
		return "", false, err
	}
	defer b.Close()
	kp := appendComponent(bp, "keys")
	k, err := childDir(b, "keys", kp, bp)
	if err != nil {
		return "", false, err
	}
	defer k.Close()
	if afterPin != nil {
		afterPin()
	}
	path := appendComponent(kp, name)
	created, file, err := save(k, kp, name, key)
	if err != nil {
		return "", false, err
	}
	defer file.Close()
	if err = verifyPath(h, b, k, file, name); err != nil {
		return "", false, err
	}
	return path, created, nil
}

func verifyPath(home, kedgr, keys, file *os.File, name string) error {
	b, err := openDir(home, ".kedgr")
	if err != nil {
		return ErrMoved
	}
	defer b.Close()
	if !samePrivate(b, kedgr, true) {
		return ErrMoved
	}
	if afterVerifyKedgr != nil {
		afterVerifyKedgr()
	}
	k, err := openDir(b, "keys")
	if err != nil {
		return ErrMoved
	}
	defer k.Close()
	if !samePrivate(k, keys, true) {
		return ErrMoved
	}
	f, err := openFile(k, name)
	if err != nil {
		return ErrMoved
	}
	defer f.Close()
	if !samePrivate(f, file, false) {
		return ErrMoved
	}
	for _, c := range []struct {
		parent   *os.File
		name     string
		expected *os.File
		dir      bool
	}{
		{k, name, f, false}, {b, "keys", k, true}, {home, ".kedgr", b, true},
	} {
		var current *os.File
		if c.dir {
			current, err = openDir(c.parent, c.name)
		} else {
			current, err = openFile(c.parent, c.name)
		}
		if err != nil {
			return ErrMoved
		}
		matches := samePrivate(current, c.expected, c.dir)
		current.Close() //nolint:errcheck // The identity and privacy checks determine whether the path moved.
		if !matches {
			return ErrMoved
		}
	}
	return nil
}

func samePrivate(a, b *os.File, dir bool) bool {
	if checkPrivate(a, dir) != nil {
		return false
	}
	ai, err := a.Stat()
	if err != nil {
		return false
	}
	bi, err := b.Stat()
	return err == nil && os.SameFile(ai, bi)
}

func childDir(parent *os.File, name, path, parentPath string) (*os.File, error) {
	err := makeDir(parent, name)
	made := err == nil
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, cannotWrite(parentPath, err)
	}
	f, err := openDir(parent, name)
	if err != nil {
		return nil, notPrivate(path)
	}
	if err = checkPrivate(f, true); err != nil {
		f.Close() //nolint:errcheck // The privacy check determines the result; close releases the directory.
		return nil, notPrivate(path)
	}
	if made {
		if err = syncDir(parent); err != nil {
			f.Close() //nolint:errcheck // The directory sync error determines the result.
			return nil, cannotWrite(parentPath, err)
		}
	}
	return f, nil
}

func readCopy(dir *os.File, folder, name string, key []byte) (*os.File, error) {
	path := appendComponent(folder, name)
	f, err := openFile(dir, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, notUsable(path)
	}
	if err = checkPrivate(f, false); err != nil {
		f.Close() //nolint:errcheck // The privacy check determines the result; close releases the file.
		return nil, notUsable(path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		f.Close() //nolint:errcheck // The read error determines the result; close releases the file.
		return nil, cannotWrite(folder, err)
	}
	if subtle.ConstantTimeCompare(b, key) != 1 {
		f.Close() //nolint:errcheck // The key comparison determines the result; close releases the file.
		return nil, occupied(path)
	}
	return f, nil
}

func save(dir *os.File, path, name string, key []byte) (bool, *os.File, error) {
	final := appendComponent(path, name)
	f, err := readCopy(dir, path, name, key)
	if err == nil {
		return false, f, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false, nil, err
	}
	var nonce [8]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return false, nil, cannotWrite(path, err)
	}
	tmp := "." + name + "." + hex.EncodeToString(nonce[:]) + ".tmp"
	stage, w, err := createStage(dir, tmp)
	if err != nil {
		return false, nil, cannotWrite(path, err)
	}
	defer w.Close()
	info, statErr := w.Stat()
	if statErr == nil {
		statErr = checkPrivate(w, false)
	}
	if statErr != nil {
		closeStage(stage)
		return false, nil, cannotWrite(path, statErr)
	}
	// The cleanup checks the created identity; it never removes a later occupant.
	cleaned := false
	defer func() {
		if !cleaned {
			removeStage(stage, info)
		}
		closeStage(stage)
	}()
	entry, err := openFile(stage.dir, stage.name)
	if err != nil {
		return false, nil, cannotWrite(path, err)
	}
	current, e := entry.Stat()
	entry.Close() //nolint:errcheck // The stat and identity comparison determine whether publication is safe.
	if e != nil || !os.SameFile(info, current) {
		return false, nil, cannotWrite(path, errors.New("temporary entry changed"))
	}
	if _, err = w.Write(key); err == nil {
		err = w.Sync()
	}
	if e := finishStageWrite(w); err == nil {
		err = e
	}
	if err != nil {
		return false, nil, cannotWrite(path, err)
	}
	linkErr := publish(stage.dir, dir, stage.name, name, info)
	if beforeCleanup != nil {
		beforeCleanup()
	}
	removeStage(stage, info)
	cleaned = true
	if err = closeStageWrite(w); err != nil {
		return false, nil, cannotWrite(path, err)
	}
	if linkErr != nil && !errors.Is(linkErr, fs.ErrExist) {
		return false, nil, cannotWrite(path, linkErr)
	}
	if err = syncDir(dir); err != nil {
		return false, nil, cannotWrite(path, err)
	}
	f, err = readCopy(dir, path, name, key)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if errors.Is(linkErr, fs.ErrExist) {
				return false, nil, occupied(final)
			}
			return false, nil, cannotWrite(path, errors.New("published copy disappeared"))
		}
		return false, nil, err
	}
	return linkErr == nil, f, nil
}
